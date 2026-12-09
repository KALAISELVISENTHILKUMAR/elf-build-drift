import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent


class EntryPointTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = pathlib.Path(temporary.name)
        subprocess.run(["sh", str(ROOT / "build.sh"), self.path], check=True)

    def run_cli(self, name, *options):
        return subprocess.run([sys.executable, ROOT / "build_drift.py", self.path / "baseline.o",
                               self.path / name, *options], capture_output=True, text=True)

    def test_rebuild_is_byte_identical(self):
        result = self.run_cli("rebuild.o", "--fail-on-drift")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["identical"])
        self.assertFalse(report["sections"]["changed"])

    def test_changed_data_and_symbol(self):
        result = self.run_cli("changed.o", "--fail-on-drift")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["identical"])
        self.assertIn(".text", report["sections"]["changed"])
        self.assertIn(".data", report["sections"]["changed"])
        self.assertIn("multiply_limit", report["symbols"]["added"])

    def test_invalid_elf(self):
        (self.path / "text.o").write_text("not an ELF")
        result = self.run_cli("text.o")
        self.assertEqual(result.returncode, 2)
        self.assertIn("expected ELF", result.stderr)


if __name__ == "__main__":
    unittest.main()
