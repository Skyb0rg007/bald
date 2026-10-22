#!/bin/sh
# Runs the PE/COFF grid on AMD64 and i386 (add --arch arm64 for the
# structural ARM64 cells), then writes the report:
#   scripts/coff-grid/run.sh [--arch amd64,i386,arm64] [--jobs N] [--filter REGEX] [--fail-on-untriaged]
# Outputs go to $COFF_GRID_WORK; see README.md.
exec python3 "$(dirname "$0")/grid.py" run "$@"
