import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent


class LiveTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.inbox=Path(temp.name)/"inbox"
        self.inbox.mkdir()

    def start(self):
        return subprocess.Popen([sys.executable, str(ROOT/"stream.py"), "--inbox", str(self.inbox)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def request(self, process, data):
        process.stdin.write(json.dumps(data)+"\n")
        process.stdin.flush()
        return json.loads(process.stdout.readline())

    def finish(self, process):
        process.stdin.close()
        self.assertEqual(process.wait(timeout=5),0)

    def test_accepts_sequential_updates_before_eof(self):
        subprocess.run(["sh",str(ROOT/"build.sh"),str(self.inbox)],check=True)
        with self.start() as process:
            self.assertTrue(self.request(process,{"artifact":"rebuild.o"})["identical"])
            (self.inbox/"incoming.o").write_bytes(b"not an object")
            self.assertFalse(self.request(process,{"artifact":"incoming.o"})["accepted"])
            (self.inbox/"incoming.o").write_bytes((self.inbox/"changed.o").read_bytes())
            new=self.request(process,{"artifact":"incoming.o"})
            self.assertFalse(new["identical"])
            self.assertIn("multiply_limit",new["symbols"]["added"])
            self.finish(process)
