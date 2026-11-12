#!/usr/bin/env python3
"""Replay a Rust project's commit history through `bald --incremental`.

    replay-cargo-history.py --bald BALD --source REPO --bin NAME --head REV \\
        [--count N] [--work DIR] [--expect-patched M] [cargo build args...]

Builds the binary at each of the last N first-parent commits before REV,
oldest first, with bald as the linker, and prints for each the route its
link took (null, patch, replace or full), its time, the time of a plain
uncached link of the same inputs, what changed and why a patch was
declined. A link that is not full is also checked against a fresh
`--incremental` link with `readelf`: the two must import and export alike.

The tally is what tells whether allowing `--incremental` still pays for
such a project: a check added elsewhere can turn every edit that adds a
call into a full link without one test failing. `--expect-patched M` fails
the run when fewer than M links were patched. rustc splits a crate into
codegen units by its incremental history, so the objects an edit rebuilds
vary from run to run: expect a number somewhat under what a run shows.

Each binary name cargo uses takes the output's size three times over on
disk (the binary, bald's copy of it and its cache); this script removes
all but the newest name's files as it goes.
"""
import argparse
import os
import re
import stat
import subprocess
import sys
import time

WRAPPER = r'''#!/bin/bash
out=; prev=
for a in "$@"; do [ "$prev" = "-o" ] && out=$a; prev=$a; done
log=$(mktemp)
clang --ld-path="$REPLAY_BALD" -Wl,--stats -Wl,--incremental "$@" 2> "$log"; rc=$?
grep -v "^bald:" "$log" >&2
if [ $rc = 0 ] && [[ "$(basename "$out")" == $REPLAY_BIN-* ]]; then
  total=$(grep -ao "total [0-9.]* ms" "$log" | tail -1 | cut -d" " -f2)
  if grep -aq replace-link "$log"; then route=replace; elif grep -aq patch-link "$log"; then route=patch
  elif grep -aq null-link "$log"; then route=null; else route=full; fi
  why=$(grep -aE "re-place (declined|not tried)" "$log" | head -1 | sed "s/.*\(declined\|not tried\): //" | cut -c1-100)
  changed=$(grep -ao "[0-9]* objects changed, [0-9]* added" "$log" | head -1)
  args=(); for a in "$@"; do [ "$a" = "$out" ] && a="$out.cmp"; args+=("$a"); done
  plain=$(BALD_CACHE=0 clang --ld-path="$REPLAY_BALD" -Wl,--stats,--no-fork "${args[@]}" 2>&1 \
          | grep -ao "total [0-9.]* ms" | tail -1 | cut -d" " -f2)
  same=yes
  if [ $route != full ]; then
    BALD_CACHE=0 clang --ld-path="$REPLAY_BALD" -Wl,--no-fork -Wl,--incremental "${args[@]}" 2> /dev/null
    view() {
      readelf -W --dyn-syms "$1" | awk '$1 ~ /^[0-9]+:$/ {print "symbol", $3, $4, $5, $6, ($7 == "UND" ? "UND" : "DEF"), $8}'
      readelf -W -d "$1" | awk '/NEEDED|SONAME|RPATH|RUNPATH|FLAGS/ {$1=""; print; next} /^ 0x/ {print $2}'
      readelf -W -V "$1" | grep "Name:" | sed "s/^ *[0-9a-fx]*: *//"
    }
    [ "$(view "$out" | sort)" = "$(view "$out.cmp" | sort)" ] || same=no
  fi
  echo "LINK route=$route ms=$total plain=$plain same=$same changed=[$changed] why=[$why]" >> "$REPLAY_LOG"
  rm -f "$out.cmp"
fi
rm -f "$log"
exit $rc
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--bald', required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--bin', required=True)
    parser.add_argument('--head', required=True)
    parser.add_argument('--count', type=int, default=17)
    parser.add_argument('--work', default='/var/tmp/bald-replay')
    parser.add_argument('--expect-patched', type=int)
    options, cargo = parser.parse_known_args()
    source = os.path.abspath(options.source)
    os.makedirs(options.work, exist_ok=True)
    wrapper, log = os.path.join(options.work, 'ld.sh'), os.path.join(options.work, 'links.log')
    with open(wrapper, 'w') as file:
        file.write(WRAPPER)
    os.chmod(wrapper, os.stat(wrapper).st_mode | stat.S_IXUSR)
    target = os.path.join(options.work, 'target')
    env = dict(os.environ, CARGO_TARGET_DIR=target, RUSTFLAGS=f'-C linker={wrapper}', REPLAY_LOG=log,
               REPLAY_BALD=os.path.abspath(options.bald), REPLAY_BIN=options.bin.replace('-', '_'))

    def git(*args):
        return subprocess.run(['git', *args], cwd=source, env=env, capture_output=True, text=True).stdout

    commits = git('rev-list', '--first-parent', '--reverse', '-n', str(options.count + 1), options.head).split()
    patched = different = 0
    for number, commit in enumerate(commits):
        git('checkout', '-q', '-f', commit)
        open(log, 'w').close()
        built = subprocess.run(['cargo', 'build', *cargo], cwd=source, env=env, capture_output=True, text=True)
        if built.returncode:
            print(number, commit[:8], 'BUILD FAILED', built.stderr[-300:].replace('\n', ' | '), flush=True)
            continue
        links = [line for line in open(log, errors='replace') if line.startswith('LINK')]
        if not links:
            print(number, commit[:8], 'no link', flush=True)
            continue
        link = dict(re.findall(r'(\w+)=(\[[^\]]*\]|\S*)', links[-1]))
        patched += link['route'] != 'full' and number > 0
        different += link['same'] != 'yes'
        print(number, commit[:8], link['route'].ljust(8), f"{float(link['ms'] or -1):8.1f} ms  plain {float(link['plain'] or -1):7.1f}",
              link['changed'], link['why'] if link['route'] == 'full' else '', '' if link['same'] == 'yes' else '!! DIFFERS',
              flush=True)
        time.sleep(1.5)
        deps = os.path.join(target, 'debug', 'deps')
        sets = {}
        for name in os.listdir(deps) if os.path.isdir(deps) else []:
            match = re.match(rf"{re.escape(env['REPLAY_BIN'])}-([0-9a-f]{{16}})(\.bald-cache.*)?$", name)
            if match:
                sets.setdefault(match.group(1), []).append(os.path.join(deps, name))
        newest = max(sets, key=lambda name: max(map(os.path.getmtime, sets[name])), default=None)
        for name, files in sets.items():
            if name != newest:
                for path in files:
                    os.remove(path)
    print(f'{patched} of {len(commits) - 1} relinks patched, {different} differing from a fresh link')
    if different or options.expect_patched is not None and patched < options.expect_patched:
        sys.exit(1)


if __name__ == '__main__':
    main()
