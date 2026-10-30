#!/bin/sh
# Reproduce the upstream revisions used by the latest benchmark campaign.
# Update these pins deliberately; benchmark runs must not follow a moving HEAD.
set -eu
REF=${BALD_REFERENCE:-/home/user/reference}
# Upstream HEADs checked on 2026-10-30.
MOLD_REV=331ac663668dc0b1f4949403854613b9b1913025
WILD_REV=d3340d287381ba4534c3d7276e06badadde8a7b7
# ripgrep is a workload, not a linker: the W10 and rust-release links.
RIPGREP_REV=af60c2de9d85e7f3d81c78601669468cf02dabab  # 15.1.0

checkout() {
    name=$1 url=$2 revision=$3
    repo=$REF/$name fresh=
    # A --no-checkout clone reports every file as a staged deletion, so only
    # an existing checkout can carry tracked changes worth protecting.
    if [ ! -d "$repo/.git" ]; then
        git clone --no-checkout "$url" "$repo"
        fresh=1
    elif [ -n "$(git -C "$repo" status --porcelain --untracked-files=no)" ]; then
        echo "update-benchmark-linkers: tracked changes in $repo; refusing checkout" >&2
        exit 1
    fi
    if [ -n "$fresh" ] || [ "$(git -C "$repo" rev-parse HEAD)" != "$revision" ]; then
        git -C "$repo" fetch --depth 1 "$url" "$revision"
        git -C "$repo" checkout --detach "$revision"
    fi
    git -C "$repo" log -1 --format='%H %s'
}

mkdir -p "$REF"
checkout mold https://github.com/rui314/mold.git "$MOLD_REV"
checkout wild https://github.com/wild-linker/wild.git "$WILD_REV"
checkout ripgrep https://github.com/BurntSushi/ripgrep.git "$RIPGREP_REV"
