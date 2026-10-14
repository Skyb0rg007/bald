#!/bin/sh
# Build the ARM64 library root that bench-large-cpp.py --arm64-runtime uses to
# smoke-run Chromium ARM64 outputs under qemu-aarch64-static. The corpus
# sysroots hold link-time files only, so the runtime comes from Ubuntu's ARM64
# ports archive, verified with the host's Ubuntu archive keyring, through a
# private APT state: the host's own APT configuration is left alone.
#
# Usage: scripts/fetch-arm64-runtime.sh DESTINATION [SUITE]   (SUITE: noble)
set -eu
[ $# -ge 1 ] || { echo "usage: $0 DESTINATION [SUITE]" >&2; exit 2; }
destination=$1
suite=${2:-noble}
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[ -r "$keyring" ] || { echo "$keyring is missing" >&2; exit 1; }
[ ! -e "$destination" ] || [ -z "$(ls -A "$destination")" ] ||
    { echo "$destination is not empty" >&2; exit 1; }

state=$(mktemp -d)
trap 'rm -rf "$state"' EXIT
mkdir -p "$state/etc/apt.conf.d" "$state/etc/preferences.d" "$state/etc/sources.list.d" \
    "$state/lists/partial" "$state/cache/archives/partial"
: > "$state/status"
for pocket in "$suite" "$suite-updates" "$suite-security"; do
    echo "deb [arch=arm64 signed-by=$keyring] http://ports.ubuntu.com/ubuntu-ports $pocket main universe"
done > "$state/etc/sources.list"
cat > "$state/apt.conf" <<EOF
APT::Architecture "arm64";
APT::Architectures { "arm64"; };
APT::Install-Recommends "false";
Acquire::Languages "none";
APT::Sandbox::User "root";
Debug::NoLocking "true";
Dir::Etc "$state/etc";
Dir::State "$state";
Dir::State::status "$state/status";
Dir::Cache "$state/cache";
EOF
export APT_CONFIG="$state/apt.conf"
apt-get -q update
# The DT_NEEDED closure of the Chromium ARM64 outputs.
apt-get -q -y --download-only install \
    libasound2t64 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 libc6 \
    libcairo2 libcups2t64 libdbus-1-3 libexpat1 libgbm1 libgcc-s1 libglib2.0-0t64 \
    libnspr4 libnss3 libpango-1.0-0 libstdc++6 libudev1 libx11-6 libxcb1 \
    libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 libxtst6 zlib1g
mkdir -p "$destination"
for package in "$state"/cache/archives/*.deb; do
    dpkg-deb -x "$package" "$destination"
done
# Merged-/usr packages leave /lib to base-files, which is not needed here.
[ -e "$destination/lib" ] || ln -s usr/lib "$destination/lib"
echo "ARM64 runtime in $destination"
