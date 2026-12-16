"""Compare trusted ELF builds without executing or rewriting them."""
import argparse
import json
import subprocess
import sys

from elf_snapshot import snapshot


def diff(before, after):
    return {"added": sorted(after.keys() - before.keys()),
            "removed": sorted(before.keys() - after.keys()),
            "changed": {key: {"before": before[key], "after": after[key]}
                        for key in sorted(before.keys() & after.keys())
                        if before[key] != after[key]}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--fail-on-drift", action="store_true")
    parser.add_argument("--expected-baseline-sha256", help="Trusted SHA-256 of the approved baseline")
    args = parser.parse_args(argv)
    try:
        before, after = snapshot(args.before, expected=args.expected_baseline_sha256), snapshot(args.after)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    identical = before["sha256"] == after["sha256"]
    result = {"identical": identical, "sha256": {"before": before["sha256"], "after": after["sha256"]}}
    result.update({key: diff(before[key], after[key])
                   for key in ("metadata", "sections", "symbols")})
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(args.fail_on_drift and not identical)


if __name__ == "__main__":
    sys.exit(main())
