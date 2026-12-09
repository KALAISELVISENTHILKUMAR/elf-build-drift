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

## Local continuous intake

Use Linux and the same prerequisites as batch. Generate benign object files with `sh build.sh inbox`, then run `python3 stream.py --inbox inbox`. Send `{"artifact":"rebuild.o"}` and then `{"artifact":"changed.o"}` as separate lines. The build runner can submit newer trusted local compiler outputs using the same request shape while the process stays open.

The worker pins the startup baseline snapshot for that process and takes a private byte copy of each submitted artifact before invoking readelf. It never executes the object file. Submit only trusted artifacts. Discuss the tradeoff between allocating a bounded private copy versus using mutable in-place path bytes: a copy costs disk I/O but keeps metadata and file hashes aligned.

Each JSON line gets a flushed reply before EOF. Check `accepted` for input errors; it does not mean the substantive result was a pass. For the inbox, use a trusted local directory. Input is limited and only flat, regular filenames are allowed; symlink endpoints are rejected. This is a local Linux process, not a deployed/watch service. The batch CLI is unchanged.
