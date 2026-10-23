#!/bin/sh
# Runs the whole grid on every architecture, then writes the report:
#   scripts/reloc-grid/run.sh [--arch x86_64,aarch64,riscv64,i386,arm,ppc64le,ppc64,loongarch64,
#       s390x,sparc64,ppc32,m68k,sh4,riscv32,aarch64_be,armeb] [--jobs N] [--filter REGEX]
#       [--options none|all|P,Q]
# Outputs go to $RELOC_GRID_WORK (default ${TMPDIR:-/tmp}/reloc-grid); see README.md.
exec python3 "$(dirname "$0")/grid.py" run "$@"
