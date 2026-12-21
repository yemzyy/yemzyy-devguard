from pathlib import Path
import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest

from devguard.cli import main, render
from devguard.scanner import check_text, scan

class RuleTests(unittest.TestCase):
    def rules(self, path, text, tracked=False):
        return {f.rule_id for f in check_text(path, text, tracked)}

    def test_key_and_token(self):
        key_header = "-----BEGIN " + "PRIVATE KEY-----"
        token = "ghp_" + "A" * 36
        self.assertEqual(self.rules("config.py", key_header + "\n" + token), {"DG001", "DG002"})

    def test_env_hardcoded_secret(self):
        self.assertIn("DG003", self.rules(".env", "DB_PASSWORD=" + "fictional-value-123"))

    def test_source_secret(self):
        self.assertIn("DG003", self.rules("config.js", 'const apiKey = "' + 'fictional-value-123"'))

    def test_public_prefix(self):
        self.assertIn("DG004", self.rules(".env", "VITE_API_KEY=" + "fictional-value-123"))

    def test_placeholder_not_detected(self):
        self.assertEqual(self.rules(".env.example", "DB_PASSWORD=your_password\nVITE_SECRET=your_secret", True), set())

    def test_environment_tracking(self):
        self.assertEqual(self.rules(".env.local", "PORT=3000", True), {"DG005"})

    def test_debug(self):
        self.assertIn("DG006", self.rules("settings.py", "DEBUG = True"))
        self.assertNotIn("DG006", self.rules("settings.py", "DEBUG = False"))

    def test_compose(self):
        text = "services:\n  app:\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock"
        self.assertEqual(self.rules("docker-compose.yml", text), {"DG007", "DG008"})

    def test_container_user(self):
        self.assertIn("DG009", self.rules("Dockerfile", "FROM example\nRUN echo hello"))
        self.assertNotIn("DG009", self.rules("Dockerfile", "FROM example\nUSER 10001"))

    def test_final_container_stage(self):
        self.assertIn("DG009", self.rules("Dockerfile", "FROM example AS build\nUSER 10001\nFROM example"))

    def test_cors(self):
        self.assertIn("DG010", self.rules("settings.json", '{"allow_origins": ["*"]}'))

    def test_workflow(self):
        self.assertIn("DG011", self.rules(".github/workflows/ci.yml", "on:\n  pull_request_target:"))
        self.assertNotIn("DG011", self.rules(".github/workflows/ci.yml", "on:\n  pull_request:"))

    def test_csp(self):
        self.assertIn("DG012", self.rules("headers.conf", "Content-Security-Policy: script-src 'self' 'unsafe-inline'"))

    def test_line_number(self):
        findings = check_text("settings.py", "\n\nDEBUG = True")
        self.assertEqual(findings[0].line, 3)

    def test_secret_never_in_finding(self):
        raw = "ghp_" + "B" * 36
        findings = check_text("config.py", raw)
        self.assertNotIn(raw, str(findings))

class ScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def put(self, name, content):
        p = self.root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
        return p

    def test_filesystem_discovery_and_exclusions(self):
        self.put("app.py", "DEBUG = True")
        self.put("node_modules/foo/config.py", "DEBUG = True")
        self.put(".git/config.py", "DEBUG = True")
        result = scan(self.root)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual([f.path for f in result.findings], ["app.py"])

    def test_binary_large_and_non_utf8_files(self):
        self.put("binary.js", b"\x00\x01")
        self.put("large.py", "x" * 101)
        self.put("invalid.py", b"\xff\xfe")
        result = scan(self.root, max_bytes=100)
        self.assertEqual(result.skipped, 3)

    def test_symlinks_ignored(self):
        target = self.put("real.py", "DEBUG = True")
        try:
            (self.root / "link.py").symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks unavailable")
        result = scan(self.root)
        self.assertEqual([f.path for f in result.findings], ["real.py"])
        self.assertGreaterEqual(result.skipped, 1)

    @unittest.skipUnless(shutil.which("git"), "git unavailable")
    def test_git_discovery_and_ignored_environment(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.put(".gitignore", ".env.local\n")
        self.put(".env.local", "DB_PASSWORD=" + "fictional-value-123")
        self.put(".env", "PORT=8080")
        subprocess.run(["git", "-C", str(self.root), "add", ".env", ".gitignore"], check=True)
        result = scan(self.root)
        self.assertEqual(result.discovery, "git")
        self.assertEqual({f.rule_id for f in result.findings}, {"DG005"})
        self.assertTrue(all(f.path != ".env.local" for f in result.findings))

    def test_json_sarif_redact_values(self):
        secret = "ghp_" + "C" * 36
        self.put("folder with space/config.js", secret)
        result = scan(self.root)
        for fmt in ("text", "json", "sarif"):
            report = render(result, fmt)
            self.assertNotIn(secret, report)
            self.assertIn("DG002", report)
        parsed = json.loads(render(result, "sarif"))
        self.assertEqual(parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "folder%20with%20space/config.js")

    def test_fail_on_and_output(self):
        self.put("config.py", "DEBUG = True")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.root)]), 0)
            self.assertEqual(main([str(self.root), "--fail-on", "medium"]), 1)
            self.assertEqual(main([str(self.root), "--fail-on", "none"]), 0)
        out = self.root / "report.sarif"
        self.assertEqual(main([str(self.root), "--format", "sarif", "--output", str(out)]), 0)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main([str(self.root), "--output", str(out)]), 2)
        self.assertEqual(json.loads(out.read_text())["version"], "2.1.0")

    def test_missing_root(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(self.root / "not-present")]), 2)

    def test_sort_and_deduplication(self):
        self.put("a.py", "DEBUG = True")
        self.put("b.py", "ghp_" + "D" * 36)
        result = scan(self.root)
        self.assertEqual([f.rule_id for f in result.findings], ["DG002", "DG006"])

if __name__ == "__main__":
    unittest.main()
