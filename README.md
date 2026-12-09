# ELF Build Drift

An AI-assisted portfolio reference for Linux build reproducibility. Compare two trusted ELF files by whole-file SHA-256, architecture metadata, named section sizes/flags/hashes, and defined global or weak function and object symbols. A file hash remains the authoritative byte-identical decision; section/symbol diffs help triage what changed.

## Setup and demo

Use Linux, Python 3.10+, GNU binutils (readelf), and a C compiler such as GCC or Clang. No Python packages are needed.

```sh
sh build.sh
python3 build_drift.py build/baseline.o build/rebuild.o --fail-on-drift
python3 build_drift.py build/baseline.o build/changed.o
python3 -m unittest -v
```

The rebuild should be byte-identical. The changed object should report .text and .data section drift and the additional multiply_limit symbol. These artifacts are generated locally from the included C file; no downloads are required.

By default, a completed comparison exits 0; --fail-on-drift exits 1 when the file bytes differ. Invalid or unsupported input exits 2. Output is JSON so it can be saved as a CI artifact.

## Design and limits

The CLI is separate from ELF snapshotting. Snapshots use GNU readelf for metadata and use bounded file reads to hash section bytes, with no disk writes to inputs and no execution of input binaries. Section groups handle repeated names; NOBITS sections retain size but have no byte digest. A symbol with only an address change is not necessarily reported as a symbol change; file and section hashes still capture byte drift. Requires a section table; not a semantic equivalence or root-cause oracle. Use only with trusted artifacts and pin toolchain versions for reproducibility across machines.
