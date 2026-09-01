# Select the committed PGO artifacts for the compiler host.
#
# The original unsuffixed profile is retained for x86-64 Linux so existing
# releases and performance tooling keep their stable paths. Other hosts use a
# target-suffixed profile: LLVM profiles cover cfg-selected machine code and
# cannot safely stand in for one another across Linux and Darwin.
PGO_HOST=$(rustc -vV | sed -n 's/^host: //p')
if [ -z "$PGO_HOST" ]; then
    echo "pgo: rustc did not report its host triple" >&2
    exit 1
fi
case $PGO_HOST in
    x86_64-unknown-linux-gnu) PGO_PROFILE_STEM=bald ;;
    *) PGO_PROFILE_STEM="bald.$PGO_HOST" ;;
esac
PGO_PROFILE="$PWD/pgo/$PGO_PROFILE_STEM.profdata"
PGO_SOURCE_KEY_FILE="$PWD/pgo/$PGO_PROFILE_STEM.source-key"
PGO_TOOLCHAIN_KEY_FILE="$PWD/pgo/$PGO_PROFILE_STEM.toolchain-key"
