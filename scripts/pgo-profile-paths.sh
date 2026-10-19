# Select host-specific PGO artifacts. LLVM profiles cover cfg-selected machine
# code and cannot safely stand in for one another across compiler hosts.
PGO_HOST=$(rustc -vV | sed -n 's/^host: //p')
if [ -z "$PGO_HOST" ]; then
    echo "pgo: rustc did not report its host triple" >&2
    exit 1
fi
PGO_PROFILE_STEM="bald.$PGO_HOST"
PGO_PROFILE="$PWD/pgo/$PGO_PROFILE_STEM.profdata"
PGO_SOURCE_KEY_FILE="$PWD/pgo/$PGO_PROFILE_STEM.source-key"
PGO_TOOLCHAIN_KEY_FILE="$PWD/pgo/$PGO_PROFILE_STEM.toolchain-key"

# The archive is canonical; LLVM reads the ignored, byte-identical cache.
PGO_PROFILE_ARCHIVE="$PGO_PROFILE.gz"
pgo_unpack_profile() {
    uv run --managed-python --script "$PWD/scripts/pgo-storage.py" unpack "$PGO_PROFILE_ARCHIVE" "$PGO_PROFILE"
}
pgo_pack_profile() {
    uv run --managed-python --script "$PWD/scripts/pgo-storage.py" pack "$PGO_PROFILE" "$PGO_PROFILE_ARCHIVE"
}
