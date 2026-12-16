"""Read-only snapshots of trusted Linux ELF artifacts."""
import hashlib
import hmac
import os
import pathlib
import re
import struct
import stat
import subprocess
import tempfile

ELF_SECTION = re.compile(
    r"^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+[0-9a-f]+\s+"
    r"([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s*([A-Z]*)\s+\d+\s+\d+\s+\d+\s*$",
    re.I | re.M,
)
SYMBOL = re.compile(r"^\s*\d+:\s+[0-9a-fA-F]+\s+(\d+)\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(.+)$")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def readelf(path, flag):
    return subprocess.run(
        ["readelf", "--wide", flag, str(path)], check=True, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=10,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ).stdout


MAX_ELF_BYTES = 32 * 1024 * 1024


def read_artifact(path):
    """Copy a bounded regular file using one descriptor; don't follow final symlinks."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_ELF_BYTES:
            raise ValueError("expected a nonempty regular ELF file at most 32 MiB")
        data = source.read(MAX_ELF_BYTES + 1)
        after = os.fstat(source.fileno())
    if (len(data) != before.st_size
            or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
        raise ValueError("artifact changed during intake")
    return data


def validate_pin(sha256, expected):
    if expected is None:
        return
    if not isinstance(expected, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("expected baseline SHA-256 must be 64 hexadecimal characters")
    if not hmac.compare_digest(sha256, expected.lower()):
        raise ValueError("baseline SHA-256 does not match the trusted pin")


def snapshot(path, expected=None):
    return snapshot_bytes(read_artifact(path), expected)


def snapshot_bytes(data, expected=None):
    """Use exactly the same private bytes for the digest and GNU readelf."""
    if not isinstance(data, bytes) or len(data) > MAX_ELF_BYTES:
        raise ValueError("expected at most 32 MiB of immutable ELF bytes")
    sha256 = digest(data)
    validate_pin(sha256, expected)
    with tempfile.TemporaryDirectory(prefix="elf-drift-") as scratch:
        frozen = pathlib.Path(scratch) / "artifact.elf"
        frozen.write_bytes(data)
        return _parse_frozen(frozen, data, sha256)


def _parse_frozen(path, data, sha256):
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("expected ELF32 or ELF64 with a valid byte order")
    if data[4] == 2 and len(data) < 64:
        raise ValueError("truncated ELF64 header")
    order = "<" if data[5] == 1 else ">"
    object_type, machine = struct.unpack_from(order + "HH", data, 16)
    metadata = {"class": "ELF32" if data[4] == 1 else "ELF64",
                "byte_order": "little" if data[5] == 1 else "big",
                "object_type": object_type, "machine": machine, "file_size": len(data)}
    sections = {}
    for name, kind, offset, length, flags in ELF_SECTION.findall(readelf(path, "--sections")):
        start, size = int(offset, 16), int(length, 16)
        if kind != "NOBITS" and start + size > len(data):
            raise ValueError(f"malformed ELF section {name}")
        record = {"kind": kind, "size": size, "flags": flags,
                  "sha256": None if kind == "NOBITS" else digest(data[start:start+size])}
        sections.setdefault(name, []).append(record)
    if not sections:
        raise ValueError("no supported named ELF sections found")
    for records in sections.values():
        records.sort(key=lambda r: (r["kind"], r["size"], r["flags"], r["sha256"] or ""))
    symbols = {}
    for line in readelf(path, "--symbols").splitlines():
        match = SYMBOL.match(line)
        if match:
            size, kind, binding, index, symbol = match.groups()
            if index != "UND" and binding in {"GLOBAL", "WEAK"} and kind in {"FUNC", "OBJECT", "TLS"}:
                entry = (kind, binding, int(size))
                if entry not in symbols.setdefault(symbol, []):
                    symbols[symbol].append(entry)
    return {"sha256": sha256, "metadata": metadata, "sections": sections,
            "symbols": {key: sorted(value) for key, value in symbols.items()}}
