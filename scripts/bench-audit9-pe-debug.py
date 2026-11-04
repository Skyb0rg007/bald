#!/usr/bin/env python3
"""Three-pair audit9 PE/debug instruction checks: BASELINE CANDIDATE OUTPUT_DIR.

Use matched optimized builds. Supply the same binary twice for calibration.
Counts cover the linker process, excluding compiler/helper children. Synthetic
controls establish their measured instruction budgets, not universal parity.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import statistics
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=pathlib.Path)
    parser.add_argument('candidate', type=pathlib.Path)
    parser.add_argument('output', type=pathlib.Path)
    parser.add_argument('--case', action='append')
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='')
    valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
    library = pathlib.Path('/workspace/tooling/valgrind/usr/libexec/valgrind')
    if library.is_dir():
        env['VALGRIND_LIB'] = str(library)
    affinity = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {affinity})

    def run(command, cwd=root):
        result = subprocess.run(list(map(str, command)), cwd=cwd, env=env, capture_output=True)
        if result.returncode:
            raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
        return result

    def write(name, text):
        path = root / name
        path.write_text(text)
        return path

    def assemble(name, text, target):
        source = write(name + '.s', text)
        obj = source.with_suffix('.o')
        run(['clang', '-target', target, '-c', source, '-o', obj])
        return str(obj)

    pe = assemble('pe', '.text\n.globl entry\nentry: ret\n' + ''.join(
        f'.globl f{i}\n.def f{i}; .scl 2; .type 32; .endef\nf{i}: movl ${i}, %eax\nret\n'
        for i in range(64)), 'x86_64-pc-windows-msvc')
    exports = [f'/export:f{i}' for i in range(64)]
    definitions = write('apis.def', 'LIBRARY apis.dll\nEXPORTS\n' + ''.join(f'api{i}\n' for i in range(128)))
    run(['llvm-dlltool', '-m', 'i386', '-d', definitions, '-l', root / 'apis.lib'])
    imports = assemble('imports', '.text\n.globl _entry\n_entry:\n' + ''.join(
        f'call _api{i}\n' for i in range(128)) + 'ret\n', 'i686-pc-windows-msvc')
    mingw = write('mingw.c', 'int config_a = 1, config_b = 2;\n'
                  '__attribute__((noinline)) int keep(int x) { return x+1; }\n'
                  'int start(void) { return keep(0); }\n')
    run(['x86_64-w64-mingw32-gcc', '-g', '-O1', '-ffunction-sections', '-c', mingw,
         '-o', root / 'mingw.o'])
    rust = write('rust.rs', '#![no_std]\n#[unsafe(no_mangle)]\n'
                 'pub extern "C" fn entry() -> i32 { helper(6) }\n'
                 '#[inline(never)] fn helper(x: i32) -> i32 { x+1 }\n')
    run(['rustc', '--crate-type=lib', '--emit=obj', '-g', '-C', 'panic=abort', '-C', 'overflow-checks=no', rust, '-o', root / 'rust.o'])
    rust_main = write('rust_main.rs', 'fn main() { std::hint::black_box(7); }\n')
    run(['rustc', '--crate-name=rust_main', '--emit=obj', '-g', '-C', 'panic=abort',
         '-C', 'overflow-checks=no', '-C', 'relocation-model=pic', rust_main,
         '-o', root / 'rust_main.o'])
    archive_dir = root / 'thin'
    archive_dir.mkdir(exist_ok=True)
    members = []
    for i in range(64):
        source = write(f'thin/member{i}.s', f'.text\n.globl f{i}\nf{i}: ' +
                       (f'call f{i+1}\n' if i < 63 else '') + 'ret\n')
        obj = source.with_suffix('.o')
        run(['clang', '-c', source, '-o', obj])
        members.append(obj.name)
    archive = archive_dir / 'libchain.a'
    archive.unlink(missing_ok=True)
    run(['ar', 'rcsT', archive.name, *members], cwd=archive_dir)
    entry = assemble('entry', '.text\n.globl _start\n_start: call f0\nret\n', 'x86_64-linux-gnu')
    ordinary = ['/dll', '/noentry', '/nodefaultlib', '/timestamp:0', pe, *exports]
    thunk = ['/machine:x86', '/entry:entry', '/subsystem:console', '/nodefaultlib', '/safeseh:no',
             '/timestamp:0', imports, str(root / 'apis.lib')]
    # Ordinary controls must remain byte-identical. The changed cases are
    # independently covered by audit9_coff/debug correctness assertions.
    cases = {
        'pe-code64': ('lld-link', ordinary, True),
        'pe-code64-merge': ('lld-link', [*ordinary, '/merge:.text=.code'], False),
        'pe-import128': ('lld-link', thunk, True),
        'pe-import128-hotpatch': ('lld-link', [*thunk, '/functionpadmin'], False),
        'mingw-dwarf-gc': ('x86_64-w64-mingw32-ld', ['--gc-sections', '-e', 'start', str(root / 'mingw.o')], False),
        'rust-gdb-index': ('ld.lld', ['-e', 'entry', '--gdb-index', str(root / 'rust.o')], False),
        # Executable-crate DWARF carries DW_AT_main_subprogram. A shared
        # structural link keeps its natural metadata while permitting std
        # references; audit9_debug separately checks real-program GDB start.
        'rust-main-index': ('ld.lld', ['-shared', '--unresolved-symbols=ignore-all',
                                      '--gdb-index', str(root / 'rust_main.o')], False),
        'thin64': ('ld.lld', [entry, 'thin/libchain.a'], True),
        'thin64-lld-map': ('ld.lld', [entry, 'thin/libchain.a', '-Map=link.map', '--why-extract=why.txt'], True),
        'thin64-gnu-map': ('ld', [entry, 'thin/libchain.a', '-Map=link.map'], True),
    }
    inputs = {str(path.relative_to(root)): digest(path) for path in root.rglob('*')
              if path.is_file() and path.suffix in ('.o', '.a', '.s', '.c', '.rs', '.def', '.lib')}
    paths = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    originals = {arm: digest(path) for arm, path in paths.items()}
    copies = {}
    for arm, path in paths.items():
        folder = root / arm
        folder.mkdir(exist_ok=True)
        binary = folder / 'executable'
        if binary.exists():
            binary.chmod(0o755)
        shutil.copyfile(path, binary)
        binary.chmod(0o555)
        copies[arm] = binary
        for driver, _, _ in cases.values():
            link = folder / driver
            link.unlink(missing_ok=True)
            link.symlink_to(binary)
    report = {
        'runner_sha256': digest(pathlib.Path(__file__).resolve()), 'input_sha256': inputs,
        'source_binary_sha256': originals, 'copied_binary_sha256': {arm: digest(path) for arm, path in copies.items()},
        'cpu_affinity': affinity, 'pairs': 3, 'instruction_budget_percent_strict': 1,
        'calibration': originals['baseline'] == originals['candidate'],
        'limitations': 'Parent linker instructions only; helper subprocess instructions excluded. '
                       'Targeted synthetic controls, not shipping wall-time or universal parity.',
        'cases': {},
    }
    report_path = root / 'report.json'
    for case, (driver, options, unchanged) in cases.items():
        if args.case and case not in args.case:
            continue
        counts = {arm: [] for arm in paths}
        output_hashes = {arm: [] for arm in paths}
        commands = {arm: [str(root / arm / driver), '--no-fork', '--threads=1', *options,
                          *(['/out:image'] if driver == 'lld-link' else ['-o', 'image'])] for arm in paths}
        for pair in range(3):
            for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
                profile = root / f'{case}-{pair}-{arm}.callgrind'
                run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *commands[arm]])
                summaries = [line for line in profile.read_text().splitlines() if line.startswith('summary: ')]
                count = int(summaries[-1].split()[1])
                assert count > 0
                counts[arm].append(count)
                output_hashes[arm].append(digest(root / 'image'))
        median = statistics.median((b / a - 1) * 100 for a, b in zip(counts['baseline'], counts['candidate']))
        equal = len(set(output_hashes['baseline'] + output_hashes['candidate'])) == 1
        calibration = report['calibration']
        passed = abs(median) < 1 if calibration else median < 1
        passed &= equal or not unchanged
        report['cases'][case] = {'commands': commands, 'instructions': counts, 'paired_median_percent': median,
                                  'unchanged_image_required': unchanged, 'images_equal': equal,
                                  'output_sha256': output_hashes, 'passed': passed}
        report_path.write_text(json.dumps(report, indent=2) + '\n')
        print(case, f'{median:+.6f}%', 'PASS' if passed else 'FAIL', flush=True)
    report['source_binary_sha256_after'] = {arm: digest(path) for arm, path in paths.items()}
    report['copied_binary_sha256_after'] = {arm: digest(path) for arm, path in copies.items()}
    report['runner_sha256_after'] = digest(pathlib.Path(__file__).resolve())
    report['input_sha256_after'] = {name: digest(root / name) for name in inputs}
    assert report['source_binary_sha256_after'] == originals
    assert report['copied_binary_sha256_after'] == report['copied_binary_sha256']
    assert report['runner_sha256_after'] == report['runner_sha256']
    assert report['input_sha256_after'] == inputs
    report['passed'] = bool(report['cases']) and all(value['passed'] for value in report['cases'].values())
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
