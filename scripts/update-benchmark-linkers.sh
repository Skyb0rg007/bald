#!/bin/sh
# Reproduce the upstream revisions used by the latest benchmark campaign.
# Update these pins deliberately; benchmark runs must not follow a moving HEAD.
set -eu
REF=${BALD_REFERENCE:-/home/user/reference}
MOLD_REV=a9c709b8a437c1e1627b065b771e32ce331ba363
WILD_REV=c9fafac582978176fde6212cef7a6aa57a43b7d4
RELD_REV=1b21f824b861c7b70cd475b477c21fe7370a4273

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
checkout reld https://github.com/zackees/reld.git "$RELD_REV"
