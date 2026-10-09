#!/bin/sh
# Reproduce the upstream revisions used by the latest benchmark campaign.
# Update these pins deliberately; benchmark runs must not follow a moving HEAD.
set -eu
REF=${BALD_REFERENCE:-/home/user/reference}
MOLD_REV=9fcf4a97d957a44e41f9881dd182dc1c59904ea9
WILD_REV=6a9928141efe12ecc2a647e44c36913d5903e777
RELD_REV=f9ca82acd7239999fef18848daa7723ae2ea5cf4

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
checkout reld https://github.com/zackees/reld.git "$RELD_REV"
