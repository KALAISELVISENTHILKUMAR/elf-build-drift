"""Read bounded local CI requests and emit one flushed JSON response per line."""
import argparse
import json
from pathlib import Path
import sys

import re
import subprocess

from build_drift import diff
from elf_snapshot import snapshot

MAX_LINE = 16384
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def artifact_path(directory, name):
    if not isinstance(name, str) or not FILENAME.fullmatch(name):
        raise ValueError("expected a single portable inbox filename")
    return directory / name


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates)


def process(directory, request, context):
    if not isinstance(request, dict) or set(request) != {"artifact"}:
        raise ValueError("request must name one artifact")
    try:
        candidate = snapshot(artifact_path(directory, request["artifact"]))
    except subprocess.SubprocessError as error:
        raise ValueError("readelf failed on reportable ELF artifact") from error
    return {"identical": context["sha256"] == candidate["sha256"],
            "sha256": {"baseline": context["sha256"], "candidate": candidate["sha256"]},
            **{key: diff(context[key], candidate[key]) for key in ("metadata", "sections", "symbols")}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inbox", type=Path, required=True)
    parser.add_argument("--expected-baseline-sha256", help="Trusted SHA-256 of the approved baseline")
    args = parser.parse_args()
    try:
        directory = args.inbox.resolve(strict=True)
        if not directory.is_dir():
            raise ValueError("inbox must be a local directory")
        context = snapshot(directory / "baseline.o", expected=args.expected_baseline_sha256)
    except (ValueError, OSError, RecursionError, TypeError, OverflowError, subprocess.SubprocessError) as error:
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
