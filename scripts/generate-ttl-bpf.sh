#!/usr/bin/env bash
# Regenerate the raw BPF instructions embedded in virtualap.
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
clang-14 -O2 -target bpf -I"/usr/include/$(gcc -dumpmachine)" \
  -c src/net/ipt/ttl_tc.bpf.c -o "$tmp/ttl.o"
llvm-objcopy-14 --dump-section "classifier=$tmp/ttl.bin" "$tmp/ttl.o"
python3 - "$tmp/ttl.bin" src/net/ipt/ttl_tc_insns.h <<'PY'
import pathlib
import struct
import sys

code = pathlib.Path(sys.argv[1]).read_bytes()
if len(code) % 8:
    raise SystemExit("BPF instruction stream is not 8-byte aligned")
words = struct.unpack(f"<{len(code) // 8}Q", code)
header = ("/* Generated from ttl_tc.bpf.c with clang-14 -O2 -target bpf.\n"
          " * SPDX-License-Identifier: GPL-3.0-or-later */\n"
          "static const unsigned long long ttl_tc_insns[] = {\n")
header += "".join(f"  0x{word:016x}ULL,\n" for word in words)
pathlib.Path(sys.argv[2]).write_text(header + "};\n")
PY
