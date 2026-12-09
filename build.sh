#!/bin/sh
set -eu
out=${1:-build}
mkdir -p "$out"
src="$(dirname "$0")/example.c"
export LC_ALL=C SOURCE_DATE_EPOCH=0
"${CC:-cc}" -O2 -g0 -fno-ident -DLIMIT=3 -c "$src" -o "$out/baseline.o"
"${CC:-cc}" -O2 -g0 -fno-ident -DLIMIT=3 -c "$src" -o "$out/rebuild.o"
"${CC:-cc}" -O2 -g0 -fno-ident -DLIMIT=7 -DEXTRA -c "$src" -o "$out/changed.o"
