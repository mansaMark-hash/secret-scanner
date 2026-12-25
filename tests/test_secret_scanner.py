from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

from secret_scanner import scan, check_line

SCRIPT = Path(__file__).resolve().parents[1] / "secret_scanner.py"
# Every value is a deliberately inert classroom fixture, not a real credential.
FAKE_PASSWORD = "NOT_A_REAL_PASSWORD_42"
FAKE_AWS_ID = "AKIA" + "Z" * 16
FAKE_GITHUB = "ghp_" + "X" * 36


class PatternTests(unittest.TestCase):
    def test_common_assignments(self):
        for line in [
            f'password="{FAKE_PASSWORD}"',
            f"API_KEY='{FAKE_PASSWORD}'",
            f'  "client_secret": "{FAKE_PASSWORD}",',
            f"database_url={FAKE_PASSWORD}",
        ]:
            with self.subTest(line=line):
                self.assertIn("credential_assignment", check_line(line))

    def test_placeholders(self):
        for line in ['password=""', 'password="your_password"', 'api_key=${API_KEY}', 'password=changeme', 'password=os.getenv("PASS")']:
            with self.subTest(line=line):
                self.assertEqual(check_line(line), set())

    def test_credential_shapes(self):
        self.assertEqual(check_line(FAKE_AWS_ID), {"aws_access_key_id"})
        self.assertEqual(check_line(FAKE_GITHUB), {"github_token_shape"})
        self.assertEqual(check_line("-----BEGIN PRIVATE KEY-----"), {"private_key_header"})

    def test_normal_content(self):
        self.assertEqual(check_line("This file describes how to set a password."), set())


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "project"
        self.root.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, relative, data):
        destination = self.root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(data, encoding="utf-8")

    def test_results_only_contain_location(self):
        self.write("src/settings.py", f"# Synthetic demo\npassword='{FAKE_PASSWORD}'\n")
        result = scan(self.root)
        self.assertEqual(result.findings[0].file, "src/settings.py")
        self.assertEqual(result.findings[0].line, 2)
        self.assertEqual(result.findings[0].kind, "credential_assignment")
        self.assertNotIn(FAKE_PASSWORD, repr(result))

    def test_multiple_files_sorted(self):
        self.write("z.txt", f"password={FAKE_PASSWORD}")
        self.write("a.txt", f"password={FAKE_PASSWORD}")
        self.assertEqual([f.file for f in scan(self.root).findings], ["a.txt", "z.txt"])

    def test_excluded_directories(self):
        for name in [".git", ".venv", "node_modules", "build"]:
            self.write(f"{name}/secret.txt", f"password={FAKE_PASSWORD}")
        result = scan(self.root)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.skipped, 4)

    def test_binary_and_oversized(self):
        (self.root / "binary.bin").write_bytes(b"\x00abc")
        (self.root / "image.png").write_bytes(b"ignored image")
        self.write("large.txt", "x" * 128)
        result = scan(self.root, max_bytes=32)
        self.assertEqual(result.scanned, 0)
        self.assertEqual(result.skipped, 3)

    def test_hidden_env_file(self):
        self.write(".env", f"PASSWORD={FAKE_PASSWORD}")
        self.assertEqual(scan(self.root).findings[0].file, ".env")

    @unittest.skipUnless(hasattr(Path, "symlink_to"), "symlinks unavailable")
    def test_symlinks_are_skipped(self):
        outside = self.root.parent / "outside"
        outside.mkdir()
        (outside / "credentials.txt").write_text(f"password={FAKE_PASSWORD}")
        try:
            (self.root / "link").symlink_to(outside, target_is_directory=True)
            (self.root / "link.txt").symlink_to(outside / "credentials.txt")
        except OSError:
            self.skipTest("symlinks unavailable")
        result = scan(self.root)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.skipped, 2)

    def test_invalid_roots_and_sizes(self):
        with self.assertRaises(ValueError):
            scan(self.root / "missing")
        with self.assertRaises(ValueError):
            scan(self.root, max_bytes=0)

    def test_cli_json_redacted(self):
        self.write("config.txt", f"PASSWORD={FAKE_PASSWORD}")
        outcome = subprocess.run([sys.executable, str(SCRIPT), str(self.root), "--json"], capture_output=True, text=True)
        self.assertEqual(outcome.returncode, 1)
        self.assertNotIn(FAKE_PASSWORD, outcome.stdout)
        self.assertNotIn(FAKE_PASSWORD, outcome.stderr)
        data = json.loads(outcome.stdout)
        self.assertEqual(data["findings"], [{"file": "config.txt", "line": 1, "kind": "credential_assignment"}])

    def test_cli_clean_and_invalid(self):
        self.write("safe.txt", "Hello, world")
        clean = subprocess.run([sys.executable, str(SCRIPT), str(self.root)], capture_output=True, text=True)
        bad = subprocess.run([sys.executable, str(SCRIPT), str(self.root / "missing")], capture_output=True, text=True)
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
