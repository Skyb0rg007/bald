#!/usr/bin/env bash
set -euo pipefail

python3 -m http.server 8765 --bind 127.0.0.1 --directory target/npm-tarballs &
server=$!
trap 'kill "$server"' EXIT
curl --fail --silent --show-error --retry 5 --retry-connrefused \
  http://127.0.0.1:8765/npm-release.json --output /dev/null
IFS=, read -ra frontends <<< "$PACKAGES"
for frontend in "${frontends[@]}"; do
  cargo binstall --no-confirm --disable-telemetry --strategies crate-meta-data \
    --target x86_64-unknown-linux-gnu --install-path "$RUNNER_TEMP/binstall-bin" \
    --manifest-path "crates/$frontend/Cargo.toml" --allow-insecure-http \
    --pkg-url 'http://127.0.0.1:8765/{name}-{target}-v{version}.tgz' "$frontend"
  for binary in "target/npm-artifacts/linux-x64-gnu/$frontend/bin/"*; do
    installed="$RUNNER_TEMP/binstall-bin/${binary##*/}"
    test -x "$installed"
    cmp "$binary" "$installed"
  done
done
