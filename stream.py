"""Read bounded local CI requests and emit one flushed JSON response per line."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_FILE = 524288
MAX_LINE = 16384
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def blob(directory, name, limit=MAX_FILE):
    if not isinstance(name, str) or not FILENAME.fullmatch(name):
        raise ValueError("expected a single portable inbox filename")
    fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise ValueError("expected a bounded regular file")
        raw = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
    if len(raw) != before.st_size or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns:
        raise ValueError("file changed during intake")
    return raw


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates)


import subprocess
import tempfile

from build_drift import diff
from elf_snapshot import snapshot

MAX_FILE = 32 * 1024 * 1024


def frozen(data):
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "artifact.o"
        path.write_bytes(data)
        return snapshot(path)


def initialize(parser, directory):
    return frozen(blob(directory, "baseline.o", MAX_FILE))


def process(directory, request, context):
    if not isinstance(request, dict) or set(request) != {"artifact"}:
        raise ValueError("request must name one artifact")
    try:
        candidate = frozen(blob(directory, request["artifact"], MAX_FILE))
    except subprocess.SubprocessError as error:
        raise ValueError("readelf failed on reportable ELF artifact") from error
    return {"identical": context["sha256"] == candidate["sha256"],
            "sha256": {"baseline": context["sha256"], "candidate": candidate["sha256"]},
            **{key: diff(context[key], candidate[key]) for key in ("metadata", "sections", "symbols")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inbox", type=Path, required=True)
    args = parser.parse_args()
    try:
        directory = args.inbox.resolve(strict=True)
        if not directory.is_dir():
            raise ValueError("inbox must be a local directory")
        context = initialize(parser, directory)
    except (ValueError, OSError, RecursionError, TypeError, OverflowError) as error:
        parser.exit(2, f"error: {error}\n")

    while line := sys.stdin.buffer.readline(MAX_LINE + 1):
        try:
            if len(line) > MAX_LINE:
                if not line.endswith(b"\n"):
                    while tail := sys.stdin.buffer.readline(MAX_LINE + 1):
                        if tail.endswith(b"\n"):
                            break
                raise ValueError("request too large")
            response = {"accepted": True, **process(directory, parse(line), context)}
        except (ValueError, OSError, RecursionError, TypeError, OverflowError) as error:
            response = {"accepted": False, "error": str(error)}
        print(json.dumps(response, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
