#!/usr/bin/env python3
"""Compare MTE tag-derivation places and RELR partition with pinned LLD.

Usage: --bald BIN --reference LLD --output DIR. --reference-only validates
fixtures against LLD while the integrated candidate is building.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--bald', type=Path)
parser.add_argument('--reference', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--reference-only', action='store_true')
options = parser.parse_args()
root = options.output.resolve()
root.mkdir(parents=True, exist_ok=True)

def run(args):
    result = subprocess.run(list(map(str, args)), cwd=root, capture_output=True)
    if result.returncode:
        raise RuntimeError(f'{args}:\n{result.stderr.decode(errors="replace")}')
    return result.stdout

class Elf:
    def __init__(self, path):
        self.data = path.read_bytes()
        assert self.data[:6] == b'\x7fELF\x02\x01'
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', self.data, start)
                         for start in range(struct.unpack_from('<Q', self.data, 40)[0],
                                            struct.unpack_from('<Q', self.data, 40)[0]
                                            + 64 * struct.unpack_from('<H', self.data, 60)[0], 64)]
        strings = self.section_bytes(self.sections[struct.unpack_from('<H', self.data, 62)[0]])
        self.named = {self.string(strings, section[0]): section for section in self.sections}
        self.symbols = {}
        for section in self.sections:
            if section[1] == 2:
                names = self.section_bytes(self.sections[section[6]])
                for at in range(section[4], section[4] + section[5], 24):
                    name, _, _, _, value, size = struct.unpack_from('<IBBHQQ', self.data, at)
                    self.symbols[self.string(names, name)] = (value, size)
        self.rela = {}
        for section in self.sections:
            if section[1] == 4 and section[2] & 2:
                for at in range(section[4], section[4] + section[5], 24):
                    place, info, addend = struct.unpack_from('<QQq', self.data, at)
                    self.rela[place] = (info & 0xffffffff, addend)
        self.relr = set()
        base = 0
        section = self.named.get('.relr.dyn')
        if section:
            for at in range(section[4], section[4] + section[5], 8):
                entry = struct.unpack_from('<Q', self.data, at)[0]
                if entry & 1:
                    for bit in range(1, 64):
                        if entry & (1 << bit):
                            self.relr.add(base + (bit - 1) * 8)
                    base += 63 * 8
                else:
                    self.relr.add(entry)
                    base = entry + 8

    @staticmethod
    def string(data, at):
        return data[at:data.index(0, at)].decode()

    def section_bytes(self, section):
        return self.data[section[4]:section[4] + section[5]]

    def word(self, address):
        for section in self.sections:
            if section[1] != 8 and section[3] <= address and address + 8 <= section[3] + section[5]:
                return struct.unpack_from('<Q', self.data, section[4] + address - section[3])[0]
        raise AssertionError(f'no bytes at {address:#x}')

sources = {
    'defs.c': '''__attribute__((visibility("hidden"))) int tagged[8] = {1};
__attribute__((visibility("hidden"), no_sanitize("memtag"))) int raw[8] = {2};
static int local[8] = {3};
int *inside = tagged + 1, *one_past = tagged + 8, *before = tagged - 1, *far_past = tagged + 128;
int *local_end = local + 8, *raw_end = raw + 8;
int *get_tagged(void) { return tagged; }
int *get_local(void) { return local; }
''',
    'cross.c': '''extern __attribute__((visibility("hidden"))) int tagged[8];
int *cross_end = tagged + 8;
int *cross_before = tagged - 1;
''',
}
objects = []
for name, source in sources.items():
    (root / name).write_text(source)
    obj = Path(name).with_suffix('.o')
    run(['clang', '--target=aarch64-linux-android34', '-march=armv8.5a+memtag',
         '-fsanitize=memtag-globals', '-fPIC', '-O2', '-c', name, '-o', obj])
    objects.append(obj)
expected = {'inside': ('tagged', 4), 'one_past': ('tagged', 32), 'before': ('tagged', -4),
            'far_past': ('tagged', 512), 'local_end': ('local', 32),
            'cross_end': ('tagged', 32), 'cross_before': ('tagged', -4)}
report = {'reference_sha256': hashlib.sha256(options.reference.read_bytes()).hexdigest(), 'cases': []}
linkers = {'reference': options.reference.resolve()}
if not options.reference_only:
    assert options.bald, '--bald is required for candidate comparisons'
    driver = root / 'ld.lld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(options.bald.resolve())
    linkers['candidate'] = driver
    report['candidate_sha256'] = hashlib.sha256(options.bald.read_bytes()).hexdigest()
for mode in ['absent', 'none', 'sync', 'async']:
    for packed in [False, True]:
        for arm, linker in linkers.items():
            name = f'{arm}-{mode}-{int(packed)}.so'
            args = ['-shared', *([] if mode == 'absent' else ['-z', f'memtag-mode={mode}'])]
            if packed:
                args += ['-z', 'pack-relative-relocs']
            run([linker, *args, *objects, '-o', name])
            image = Elf(root / name)
            active = mode in ['sync', 'async']
            assert ('.memtag.globals.dynamic' in image.named) == active, name
            for field, (target, delta) in expected.items():
                place = image.symbols[field][0]
                address, size = image.symbols[target]
                if active:
                    assert place not in image.relr, (name, field, 'tagged target packed into RELR')
                    assert image.rela.get(place) == (1027, address + delta), (name, field, image.rela.get(place))
                    offset = (-delta if delta < 0 or delta >= size else 0) & ((1 << 64) - 1)
                    assert image.word(place) == offset, (name, field, image.word(place), offset)
                elif packed:
                    assert place in image.relr, (name, field, 'disabled tagging blocked RELR')
            raw_place = image.symbols['raw_end'][0]
            assert (raw_place in image.relr) == packed, (name, 'untagged target partition')
            if active:
                for target in ['tagged', 'local']:
                    matches = [place for place, relocation in image.rela.items()
                               if relocation == (1027, image.symbols[target][0])]
                    assert matches, (name, target, 'no loader-tagged GOT slot')
                    assert all(image.word(place) == 0 for place in matches), (name, target, 'GOT tag derivation')
            report['cases'].append({'arm': arm, 'mode': mode, 'packed': packed, 'passed': True})
            print(name, 'passed', flush=True)
# A fixed executable has no RELATIVE record for its local GOT slots. The
# content-stage tag path must preserve their absolute values. Pinned LLD23
# crashes for this active-MTE EXEC combination, so this is an independent
# ELF relocation invariant, not a successful reference comparison.
if not options.reference_only:
    (root / 'exec.c').write_text('__attribute__((visibility("hidden"))) int tagged_exec[16] = {1};\n'
                                  'extern int dependency(int); int *get_tagged_exec(void) { return tagged_exec; }\n'
                                  'void _start(void) { dependency(*get_tagged_exec()); }\n')
    (root / 'dependency.c').write_text('int dependency(int x) { return x + 1; }\n')
    run(['clang', '--target=aarch64-linux-android34', '-march=armv8.5a+memtag',
         '-fsanitize=memtag-globals', '-fPIC', '-O2', '-c', 'exec.c', '-o', 'exec.o'])
    run(['clang', '--target=aarch64-linux-android34', '-fPIC', '-O2', '-c', 'dependency.c', '-o', 'dependency.o'])
    run([linkers['reference'], '-shared', '--soname=libdependency.so', 'dependency.o', '-o', 'libdependency.so'])
    run([linkers['candidate'], '-z', 'memtag-mode=sync', 'exec.o', 'libdependency.so', '-o', 'candidate-exec'])
    image = Elf(root / 'candidate-exec')
    assert struct.unpack_from('<H', image.data, 16)[0] == 2, 'fixed ELF executable required'
    function = image.symbols['get_tagged_exec'][0]
    instructions = image.word(function)
    adrp, load = instructions & 0xffffffff, instructions >> 32
    assert adrp & 0x9f000000 == 0x90000000 and load & 0xffc00000 == 0xf9400000, 'tagged GOT load required'
    page = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2)
    if page & (1 << 20): page -= 1 << 21
    slot = (function & ~4095) + (page << 12) + ((load >> 10) & 4095) * 8
    assert slot not in image.rela and slot not in image.relr, 'this fixed slot must not have a loader relocation'
    assert image.word(slot) == image.symbols['tagged_exec'][0], 'unrelocated tagged EXEC GOT slot lost its absolute address'
    report['cases'].append({'arm': 'candidate', 'mode': 'nonpie-needed-dso-invariant', 'packed': False, 'passed': True})
    print('candidate non-PIE GOT invariant passed', flush=True)
report['passed'] = all(case['passed'] for case in report['cases'])
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
