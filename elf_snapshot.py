"""Read-only snapshots of trusted Linux ELF artifacts."""
import hashlib
import pathlib
import re
import struct
import subprocess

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


def snapshot(path):
    path = pathlib.Path(path).resolve(strict=True)
    if not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("expected a regular ELF file at most 32 MiB")
    data = path.read_bytes()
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
    return {"sha256": digest(data), "metadata": metadata, "sections": sections,
            "symbols": {key: sorted(value) for key, value in symbols.items()}}
