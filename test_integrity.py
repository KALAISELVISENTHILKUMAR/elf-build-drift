"""Regression tests for trusted baselines and immutable inspection."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import elf_snapshot

ROOT = Path(__file__).resolve().parent


class EvidenceIntegrity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.inbox = Path(tmp.name)
        subprocess.run(["sh", str(ROOT / "build.sh"), self.inbox], check=True)
        self.baseline = self.inbox / "baseline.o"
        self.approved = self.baseline.read_bytes()
        self.pin = sha256(self.approved).hexdigest()

    def cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "build_drift.py"),
                               self.baseline, self.inbox / "rebuild.o", *args],
                              capture_output=True, text=True, timeout=20)

    def test_matching_baseline_pin_records_real_digest(self):
        result = self.cli("--expected-baseline-sha256", self.pin.upper())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["sha256"]["before"], self.pin)

    def test_bad_pin_or_replacement_produces_no_verdict(self):
        malformed = self.cli("--expected-baseline-sha256", "")
        self.assertEqual(malformed.returncode, 2)
        self.assertEqual(malformed.stdout, "")
        self.baseline.write_bytes((self.inbox / "changed.o").read_bytes())
        mismatch = self.cli("--expected-baseline-sha256", self.pin)
        self.assertEqual(mismatch.returncode, 2)
        self.assertEqual(mismatch.stdout, "")
        self.assertIn("trusted pin", mismatch.stderr)

    def test_readelf_work_isolation_when_original_changes(self):
        readelf = elf_snapshot.readelf
        with patch.object(elf_snapshot, "readelf") as observe:
            def inspect(path, flag):
                self.assertNotEqual(path, self.baseline)
                self.assertEqual(path.read_bytes(), self.approved)
                self.baseline.write_bytes(b"replaced after intake")
                return readelf(path, flag)
            observe.side_effect = inspect
            actual = elf_snapshot.snapshot(self.baseline, expected=self.pin)
            self.assertEqual(actual["sha256"], self.pin)
            self.assertGreaterEqual(observe.call_count, 2)
            self.assertIn("add_limit", actual["symbols"])
            self.assertEqual(self.baseline.read_bytes(), b"replaced after intake")

    def test_symlink_and_fifo_rejected_without_hanging(self):
        self.baseline.unlink()
        self.baseline.symlink_to(self.inbox / "rebuild.o")
        self.assertEqual(self.cli().returncode, 2)
        self.baseline.unlink()
        os.mkfifo(self.baseline)
        self.assertEqual(self.cli().returncode, 2)

    def test_stream_checks_approved_baseline_before_intake(self):
        command = [sys.executable, ROOT / "stream.py", "--inbox", self.inbox,
                   "--expected-baseline-sha256"]
        event = json.dumps({"artifact": "rebuild.o"}) + "\n"
        good = subprocess.run([*command, self.pin], input=event, capture_output=True,
                              text=True, timeout=20)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertTrue(json.loads(good.stdout)["identical"])
        bad = subprocess.run([*command, "0" * 64], input=event, capture_output=True,
                             text=True, timeout=20)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, "")
        self.assertIn("trusted pin", bad.stderr)
