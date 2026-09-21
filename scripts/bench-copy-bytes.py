#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Measure the release length check in copy_bytes; retain samples and assembly.

Diagnostic only: hot buffers, one pinned CPU, no whole-link regression claim.
The baseline bypasses the safe wrapper's assertion, reaching the same unchecked
implementation used by validated output jobs. All timed slices have equal lengths.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess

import bench_stats

ROOT = Path(__file__).resolve().parent.parent
RUST = r'''
use std::{hint::black_box, io::{self, BufRead, Write}, time::Instant};

#[inline(never)]
#[unsafe(no_mangle)]
pub fn independent_old(dst: &mut [u8], src: &[u8]) { old::copy_bytes(dst, src); }
#[inline(never)]
#[unsafe(no_mangle)]
pub fn independent_checked(dst: &mut [u8], src: &[u8]) { checked::copy_bytes(dst, src); }
#[inline(never)]
#[unsafe(no_mangle)]
pub fn equal_old(dst: &mut [u8], src: &[u8], n: usize) {
    old::copy_bytes(&mut dst[..n], &src[..n]);
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn equal_checked(dst: &mut [u8], src: &[u8], n: usize) {
    checked::copy_bytes(&mut dst[..n], &src[..n]);
}

#[inline(never)]
fn run<const CHECK: bool, const EQUAL: bool>(dst: &mut [u8], src: &[u8], n: usize, count: usize) {
    for _ in 0..count {
        if EQUAL {
            let d = black_box(&mut *dst);
            let s = black_box(src);
            if CHECK { checked::copy_bytes(&mut d[..n], &s[..n]); }
            else { old::copy_bytes(&mut d[..n], &s[..n]); }
        } else {
            let d = black_box(&mut dst[..n]);
            let s = black_box(&src[..n]);
            if CHECK { checked::copy_bytes(d, s); }
            else { old::copy_bytes(d, s); }
        }
    }
}
fn main() {
    let src: Vec<u8> = (0..4104).map(|i| (i % 251) as u8).collect();
    let mut dst = vec![0; src.len()];
    // Validate all lengths and both offset slices before any timing.
    for n in 0..=4096 {
        independent_old(&mut dst[1..1+n], &src[3..3+n]);
        assert_eq!(&dst[1..1+n], &src[3..3+n]);
        dst.fill(255);
        independent_checked(&mut dst[1..1+n], &src[3..3+n]);
        assert_eq!(&dst[1..1+n], &src[3..3+n]);
        equal_old(&mut dst[1..], &src[3..], n);
        equal_checked(&mut dst[1..], &src[3..], n);
    }
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let x: Vec<usize> = line.split_whitespace().map(|x| x.parse().unwrap()).collect();
        let (mode, arm, n, count) = (x[0], x[1], x[2], x[3]);
        let start = Instant::now();
        match (mode, arm) {
            (0, 1) => run::<true, false>(&mut dst[1..], &src[3..], n, count),
            (0, _) => run::<false, false>(&mut dst[1..], &src[3..], n, count),
            (1, 1) => run::<true, true>(&mut dst[1..], &src[3..], n, count),
            (1, _) => run::<false, true>(&mut dst[1..], &src[3..], n, count),
            _ => panic!("invalid mode"),
        }
        let ns = start.elapsed().as_nanos();
        assert_eq!(&dst[1..1+n], &src[3..3+n]);
        println!("{ns}");
        io::stdout().flush().unwrap();
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int, required=True)
    parser.add_argument('--rounds', type=int, default=24)
    args = parser.parse_args()
    if args.rounds < 6 or args.rounds % 6:
        parser.error('rounds must be a positive multiple of six')
    if args.cpu not in os.sched_getaffinity(0):
        parser.error('CPU is outside the allowed affinity')
    args.output.mkdir(parents=True, exist_ok=False)
    source = (ROOT / 'crates/bald-output-bytes/src/lib.rs').read_text()
    start = source.index('#[inline]\npub fn copy_bytes')
    function = source[start:source.index('\n#[cfg(', start)].strip()
    check = 'assert_eq!(dst.len(), src.len());'
    assert function.count(check) == 1
    baseline = function.replace(check, 'debug_assert_eq!(dst.len(), src.len());')
    report = dict(cpu=args.cpu, rounds=args.rounds, host=platform.uname()._asdict(),
                  rustc=subprocess.check_output(['rustc', '-Vv'], text=True),
                  source_sha256=hashlib.sha256(source.encode()).hexdigest(), results=[])
    sizes = [0, 1, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 512, 4096]
    for layout in range(2):
        modules = [f'mod old {{ {baseline} }}', f'mod checked {{ {function} }}']
        if layout:
            modules.reverse()
        path = args.output / f'copy-{layout}.rs'
        path.write_text('\n'.join(modules) + RUST)
        binary = path.with_suffix('')
        command = ['rustc', '--edition=2024', '-Copt-level=3', '-Ccodegen-units=1',
                   '--emit=link,asm', str(path), '-o', str(binary)]
        subprocess.run(command, check=True)
        with subprocess.Popen(['taskset', '-c', str(args.cpu), str(binary)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            def sample(mode, arm, n, count):
                child.stdin.write(f'{mode} {arm} {n} {count}\n')
                child.stdin.flush()
                return int(child.stdout.readline())
            for mode in range(2):
                for size in sizes:
                    # Calibrate once, then fix iterations for all arms and rounds.
                    elapsed = sample(mode, 0, size, 20000)
                    count = max(20000, min(10000000, int(20000 * 3000000 / elapsed)))
                    for arm in range(3):
                        sample(mode, arm, size, count)
                    key = f'copy:{layout}:{mode}:{size}'
                    orders = bench_stats.balanced_arm_orders(['0', '1', '2'], args.rounds, key)
                    samples = [[], [], []]
                    for order in orders:
                        for arm in order:
                            samples[int(arm)].append(sample(mode, int(arm), size, count) / count)
                    ratio = bench_stats.paired_ratio(samples[0], samples[1], key)
                    control = bench_stats.paired_ratio(samples[0], samples[2], key + ':control')
                    row = dict(layout=layout, mode=['independent', 'equal'][mode], size=size,
                               count=count, orders=orders, ns_per_copy=samples,
                               checked_over_old=ratio, control_over_old=control)
                    report['results'].append(row)
                    print(f'{layout} {row["mode"]:11s} {size:4d}: '
                          f'{statistics.median(samples[0]):.3f} -> {statistics.median(samples[1]):.3f} ns; '
                          f'ratio {ratio[0]:.4f} [{ratio[1]:.4f}, {ratio[2]:.4f}], control {control[0]:.4f}', flush=True)
            child.stdin.close()
            if child.wait() != 0:
                raise RuntimeError('benchmark failed')
    (args.output / 'results.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
