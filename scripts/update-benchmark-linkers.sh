#!/bin/sh
# Reproduce the upstream revisions used by the latest benchmark campaign.
# Update these pins deliberately; benchmark runs must not follow a moving HEAD.
set -eu
REF=${BALD_REFERENCE:-/home/user/reference}
MOLD_REV=0e9fa3df085572d61ba452a64118838856c201ba
WILD_REV=dc695e66ef2dfdb48e8b0bedf41314f0e31d15c9

checkout() {
    name=$1 url=$2 revision=$3
    repo=$REF/$name
    if [ ! -d "$repo/.git" ]; then
        git clone --no-checkout "$url" "$repo"
    fi
    if [ -n "$(git -C "$repo" status --porcelain --untracked-files=no)" ]; then
        echo "update-benchmark-linkers: tracked changes in $repo; refusing checkout" >&2
        exit 1
    fi
    if [ "$(git -C "$repo" rev-parse HEAD)" != "$revision" ]; then
        git -C "$repo" fetch --depth 1 "$url" "$revision"
        git -C "$repo" checkout --detach "$revision"
    fi
    git -C "$repo" log -1 --format='%H %s'
}

mkdir -p "$REF"
checkout mold https://github.com/rui314/mold.git "$MOLD_REV"
checkout wild https://github.com/wild-linker/wild.git "$WILD_REV"
