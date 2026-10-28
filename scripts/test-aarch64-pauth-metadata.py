#!/usr/bin/env python3
"""Whole-linker PAuth core metadata, policies and partial/retained replay.

Both native ELF and universal LLD drivers are exercised in ELF64LE/BE.
Pinned LLD23 is the common oracle. Full-width attribute identities and
normalized invalid encodings deliberately correct its documented ABI bugs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

from correctness_elf_support import Elf
from reference_lld import reference_lld

PROPERTY = 0xc0000001
SMALL = (1, 7)
WIDE = (0x123456789abcdef0, 0xfedcba9876543210)
LOW = tuple(value & 0xffffffff for value in WIDE)
WIDE_B = (WIDE[0], WIDE[1] ^ (1 << 48))


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            value.update(block)
    return value.hexdigest()


def checked(command, **kwargs):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=90, **kwargs)
    assert result.returncode == 0, (list(map(str, command)), result.returncode, result.stderr.decode(errors='replace'))
    return result


def uleb(value):
    result = bytearray()
    while True:
        byte, value = value & 127, value >> 7
        result.append(byte | (128 if value else 0))
        if not value:
            return bytes(result)


def attribute_bytes(core, endian, overflow=False):
    platform = b'\xff' * 11 + b'\x00' if overflow else uleb(core[0])
    body = b'aeabi_pauthabi\0\0\0\x01' + platform + b'\x02' + uleb(core[1])
    return b'A' + struct.pack(endian + 'I', len(body) + 4) + body


def note_bytes(core, endian, duplicate=False, malformed=None):
    payload = struct.pack(endian + 'QQ', *core)
    if malformed == 'short':
        payload = payload[:8]
    size = 16 if malformed == 'truncated' else len(payload)
    if malformed == 'truncated':
        payload = payload[:8]
    prop = struct.pack(endian + 'II', PROPERTY, size) + payload
    prop += bytes((-len(prop)) % 8)
    if duplicate:
        prop += prop
    return struct.pack(endian + 'III', 4, len(prop), 5) + b'GNU\0' + prop


def object_file(folder, name, big, *, note=None, attrs=None, duplicate=False, malformed=None,
                overflow=False, x86=False, attrs_raw=None):
    target = 'x86_64-linux-gnu' if x86 else ('aarch64_be-linux-gnu' if big else 'aarch64-linux-gnu')
    endian = '>' if big else '<'
    text = f'.text\n.globl probe_{name}\nprobe_{name}: ret\n'
    for section, data in [
        ('.note.gnu.property,"a",%note\n.p2align 3', note_bytes(note, endian, duplicate, malformed) if note is not None else None),
        ('.ARM.attributes,"",%0x70000003', attrs_raw if attrs_raw is not None else (attribute_bytes(attrs, endian, overflow) if attrs is not None else None)),
    ]:
        if data is not None:
            text += '.section ' + section + '\n.byte ' + ','.join(map(str, data)) + '\n'
    text += '.section .note.GNU-stack,"",' + ('@progbits' if x86 else '%progbits') + '\n'
    source = folder / (name + '.s')
    source.write_text(text)
    output = source.with_suffix('.o')
    checked(['clang', '--target=' + target, '-c', source, '-o', output])
    return output


def output_core(path, big, partial=False):
    image = Elf(path)
    assert image.wide and image.endian == ('>' if big else '<'), 'wrong output class/byte order'
    assert struct.unpack_from(image.endian + 'H', image.data, 16)[0] == (1 if partial else 3)
    section = image.sections.get('.note.gnu.property')
    if section is None:
        return None
    assert section[1] == 7 and section[2] & 2 and section[8] == 8, section
    data, cores, at = image.section_bytes(section), [], 0
    word = lambda offset: struct.unpack_from(image.endian + 'I', data, offset)[0]
    while at < len(data):
        names, size, kind = (word(at + off) for off in (0, 4, 8))
        descriptor = (at + 12 + names + 7) & ~7
        end = descriptor + size
        assert names == 4 and kind == 5 and data[at + 12:at + 16] == b'GNU\0' and end <= len(data)
        cursor = descriptor
        while cursor < end:
            property_kind, payload_size = word(cursor), word(cursor + 4)
            assert cursor + 8 + payload_size <= end
            if property_kind == PROPERTY:
                assert payload_size == 16
                cores.append(struct.unpack_from(image.endian + 'QQ', data, cursor + 8))
            cursor += 8 + ((payload_size + 7) & ~7)
        assert cursor == end
        at = (end + 7) & ~7
    assert len(cores) <= 1, ('duplicate output core identities', cores)
    if cores and not partial:
        note_ranges = [p for p in image.segments if p[0] == 4]
        property_ranges = [p for p in image.segments if p[0] == 0x6474e553]
        assert any(p[3] <= section[3] and section[3] + section[5] <= p[3] + p[5] for p in note_ranges)
        assert any(p[3] == section[3] and p[5] == section[5] for p in property_ranges)
    return cores[0] if cores else None


def output_attributes(path, big, required=False):
    image = Elf(path)
    section = image.sections.get('.ARM.attributes')
    assert section is not None or not required, 'missing output attributes for marked/mixed inputs'
    if section is None:
        return None, None
    data, at, core, features = image.section_bytes(section), 1, None, 0
    assert data[:1] == b'A'
    while at < len(data):
        size = struct.unpack_from(image.endian + 'I', data, at)[0]
        end = at + size
        assert at + 4 <= end <= len(data)
        name_end = data.index(0, at + 4, end)
        name, cursor = data[at + 4:name_end], name_end + 1
        comprehension, parameter_type = data[cursor:cursor + 2]
        cursor += 2
        assert parameter_type == 0
        values = {}
        while cursor < end:
            pair = []
            for _ in range(2):
                value, shift = 0, 0
                while True:
                    assert cursor < end and shift < 70
                    byte = data[cursor]
                    cursor += 1
                    value |= (byte & 127) << shift
                    if not byte & 128:
                        break
                    shift += 7
                assert value < 1 << 64
                pair.append(value)
            values[pair[0]] = pair[1]
        if name == b'aeabi_pauthabi':
            assert comprehension == 0 and set(values) == {1, 2}, ('PAuth output must be required', values)
            core = (values[1], values[2])
            if core == (0, 1):
                core = (0, 0)
        elif name == b'aeabi_feature_and_bits':
            features = sum(1 << tag for tag, value in values.items() if value == 1)
        at = end
    return core, features


class Runner:
    def __init__(self, name, binary, folder, report, big, flavor="lld"):
        self.name, self.folder, self.report, self.big = name, folder, report, big
        folder.mkdir(parents=True, exist_ok=True)
        self.reference = name == 'reference'
        self.binary = binary
        if not self.reference:
            self.binary = folder / ('ld' if flavor == 'gnu' else 'ld.lld')
            if self.binary.is_symlink():
                self.binary.unlink()
            self.binary.symlink_to(binary.resolve())

    def link(self, label, objects, *, flags=(), expected=None, success=True, fragments=(),
             warnings=None, partial=False, retained=False, output=None, null=None, require_attributes=False):
        output = self.folder / (output or (label + ('.o' if partial else '.so')))
        options = ['-r'] if partial else ['-shared']
        options += ['--build-id=none', *flags]
        if not self.reference:
            options += ['--no-fork', '--threads=1', '--stats']
            if not partial:
                options += ['--incremental', '--spare-program-headers=4']
        env = dict(os.environ, BALD_CACHE=str(self.folder / 'cache') if retained else 'off')
        command = [self.binary, *options, *objects, '-o', output]
        result = subprocess.run(list(map(str, command)), cwd=self.folder, env=env,
                                capture_output=True, timeout=90)
        text = result.stderr.decode(errors='replace')
        actual_null = bool(re.search(r'(^|\n)bald:\s+null[- ]link:\s+', text))
        row = dict(frontend=self.name, endian='BE' if self.big else 'LE', case=label,
                   command=list(map(str, command)), status=result.returncode, stderr=text,
                   actual_null=actual_null, expected_success=success)
        self.report['cases'].append(row)
        self.flush()
        assert (result.returncode == 0) == success, row
        for fragment in fragments:
            assert fragment.lower() in text.lower(), (fragment, row)
        if warnings is not None:
            observed = sum('warning:' in line and 'pauth-report:' in line for line in text.splitlines())
            assert observed == warnings, (warnings, observed, row)
        if null is not None:
            assert actual_null == null, ('unexpected actual route', row)
        if success:
            actual_core = output_core(output, self.big, partial)
            assert actual_core == expected, (label, actual_core, expected, row)
            if not self.reference:
                attr_core, features = output_attributes(output, self.big, require_attributes)
                if features is not None:
                    assert attr_core == expected, ('output attributes lost signing identity', attr_core, expected, row)
                    row.update(attribute_core=attr_core, attribute_features=features)
            row.update(core=actual_core, core_hex=[f'0x{value:016x}' for value in actual_core] if actual_core else None, output_sha256=digest(output))
        self.flush()
        return output, row

    def flush(self):
        self.report['destination'].write_text(json.dumps({k: v for k, v in self.report.items() if k != 'destination'}, indent=2) + '\n')


def fixtures(folder, big):
    folder.mkdir(parents=True, exist_ok=True)
    specs = {
        'note_small': dict(note=SMALL), 'note_wide': dict(note=WIDE), 'note_low': dict(note=LOW),
        'attrs_small': dict(attrs=SMALL), 'attrs_wide': dict(attrs=WIDE), 'attrs_wide_b': dict(attrs=WIDE_B),
        'both_small': dict(note=SMALL, attrs=SMALL), 'both_wide': dict(note=WIDE, attrs=WIDE),
        'invalid_note': dict(note=(0, 0)), 'invalid_attrs': dict(attrs=(0, 1)),
        'invalid_both': dict(note=(0, 0), attrs=(0, 1)), 'unmarked_attrs': dict(attrs=(0, 0)),
        'platform_bad': dict(note=(2, SMALL[1])), 'schema_bad': dict(note=(SMALL[0], 8)),
        'both_bad': dict(note=SMALL, attrs=(2, SMALL[1])),
        'double': dict(note=SMALL, duplicate=True), 'short': dict(note=SMALL, malformed='short'),
        'truncated': dict(note=SMALL, malformed='truncated'),
        'overflow': dict(attrs=(1, 1), overflow=True), 'reserved': dict(attrs=(0, 2)),
        'plain_before': {}, 'plain_after': {},
    }
    endian = '>' if big else '<'
    def raw(vendor, comprehension, values):
        body = vendor + bytes([0, comprehension, 0]) + values
        return b'A' + struct.pack(endian + 'I', len(body) + 4) + body
    specs.update({
        'required_vendor': dict(attrs_raw=raw(b'anon_future', 0, bytes([1, 42]))),
        'optional_vendor': dict(attrs_raw=raw(b'anon_future', 1, bytes([1, 42]))),
        'required_tag': dict(attrs_raw=raw(b'aeabi_pauthabi', 0, bytes([1, 1, 2, 7, 99, 42]))),
        'optional_tag': dict(attrs_raw=raw(b'aeabi_pauthabi', 1, bytes([1, 1, 2, 7, 99, 42]))),
        'known_features': dict(attrs_raw=raw(b'aeabi_feature_and_bits', 0, bytes([0, 1, 1, 1, 2, 1]))),
    })
    return {name: object_file(folder, name, big, **spec) for name, spec in specs.items()}


def common_cases(runner, obj):
    for name, pair in [('note_small', SMALL), ('note_wide', WIDE), ('attrs_small', SMALL),
                       ('both_small', SMALL), ('invalid_note', (0, 0)), ('invalid_attrs', (0, 0)),
                       ('unmarked_attrs', None), ('plain_before', None)]:
        runner.link(name, [obj[name]], expected=pair, warnings=0)
    runner.link('note_and_attributes_objects', [obj['note_small'], obj['attrs_small']], expected=SMALL)
    for name in ['platform_bad', 'schema_bad']:
        runner.link(name, [obj['note_small'], obj[name]], success=False,
                    fragments=['incompatible values of AArch64 PAuth core info'])
    runner.link('note_attribute_conflict', [obj['both_bad']], success=False,
                fragments=['conflicting AArch64 PAuth data'])
    runner.link('double_note', [obj['double']], success=False,
                fragments=['multiple GNU_PROPERTY_AARCH64_FEATURE_PAUTH'])
    runner.link('short_note', [obj['short']], success=False, fragments=['expected 16 bytes'])
    runner.link('truncated_note', [obj['truncated']], success=False, fragments=['property'])
    mixed = [obj['plain_before'], obj['note_small'], obj['plain_after']]
    runner.link('default_missing_policy', mixed, expected=SMALL, warnings=0)
    for level in ['none', 'warning', 'error']:
        runner.link('mixed_report_' + level, mixed, flags=['-z', 'pauth-report=' + level],
                    expected=SMALL, success=level != 'error', warnings=2 if level == 'warning' else 0,
                    fragments=['plain_before.o', 'plain_after.o', 'pauth-report:'] if level != 'none' else [])
    runner.link('unmarked_report_error', [obj['plain_before'], obj['plain_after']],
                flags=['-z', 'pauth-report=error'], warnings=0)
    runner.link('report_last_none', mixed, expected=SMALL, warnings=0,
                flags=['-z', 'pauth-report=error', '-z', 'pauth-report=none'])
    runner.link('report_last_error', mixed, success=False,
                flags=['-z', 'pauth-report=none', '-z', 'pauth-report=error'], fragments=['pauth-report:'])
    for value in ['pauth-report', 'pauth-report=', 'pauth-report=bogus']:
        runner.link('invalid_policy_' + value.replace('=', '_'), [obj['note_small']], success=False,
                    flags=['-z', value], fragments=['unknown -z pauth-report'])


def abi_exceptions(runner, obj):
    if runner.reference:
        runner.link('wide_attribute_truncation_oracle', [obj['attrs_wide']], expected=LOW)
        runner.link('wide_false_alias_oracle', [obj['attrs_wide'], obj['note_low']], expected=LOW)
        runner.link('wide_note_attr_conflict_oracle', [obj['both_wide']], success=False,
                    fragments=['conflicting AArch64 PAuth data'])
        runner.link('wide_mixed_conflict_oracle', [obj['attrs_wide'], obj['note_wide']], success=False,
                    fragments=['incompatible values of AArch64 PAuth core info'])
        runner.link('invalid_normalization_oracle', [obj['invalid_both']], success=False,
                    fragments=['conflicting AArch64 PAuth data'])
    else:
        runner.link('wide_attributes_lossless', [obj['attrs_wide']], expected=WIDE)
        runner.link('wide_false_alias_rejected', [obj['attrs_wide'], obj['note_low']], success=False,
                    fragments=['incompatible values of AArch64 PAuth core info'])
        runner.link('wide_note_attributes_match', [obj['both_wide']], expected=WIDE)
        runner.link('wide_mixed_sources_match', [obj['attrs_wide'], obj['note_wide']], expected=WIDE)
        runner.link('invalid_normalized_pair_matches', [obj['invalid_both']], expected=(0, 0))
        runner.link('overflowing_attributes_rejected', [obj['overflow']], success=False,
                    fragments=['overflowing AArch64 PAuth'])
        runner.link('reserved_attributes_rejected', [obj['reserved']], success=False,
                    fragments=['reserved AArch64 PAuth'])


def required_attribute_cases(runner, obj):
    if runner.reference:
        return
    runner.link('unknown_required_vendor', [obj['required_vendor']], success=False,
                fragments=['unknown required', 'anon_future'])
    runner.link('unknown_optional_vendor', [obj['optional_vendor']], require_attributes=True)
    runner.link('unknown_required_tag', [obj['required_tag']], success=False,
                fragments=['unknown required AArch64 PAuth attribute 99'])
    runner.link('unknown_optional_tag', [obj['optional_tag']], expected=SMALL, require_attributes=True)
    output, _ = runner.link('known_required_feature_vendor', [obj['known_features']], require_attributes=True)
    assert output_attributes(output, runner.big, True) == (None, 7)
    partial, _ = runner.link('partial_mixed_wide_attributes', [obj['note_wide'], obj['attrs_wide']],
                             partial=True, expected=WIDE, require_attributes=True)
    runner.link('partial_mixed_wide_final', [partial], expected=WIDE, require_attributes=True)
    partial, _ = runner.link('partial_invalid_attributes', [obj['invalid_both']],
                             partial=True, expected=(0, 0), require_attributes=True)
    runner.link('partial_invalid_final', [partial], expected=(0, 0), require_attributes=True)


def donor_cases(runner, obj, gnu=False):
    # GNU consumes donor metadata; LLD treats every donor as unmarked, even
    # when ignored sections have incompatible or malformed PAuth identities.
    if gnu:
        for name in ['note_small', 'attrs_small', 'both_small']:
            runner.link('gnu_donor_' + name, [obj['plain_before']],
                        flags=['--just-symbols=' + str(obj[name])], expected=SMALL)
        for name in ['schema_bad', 'attrs_wide_b', 'both_bad']:
            runner.link('gnu_donor_conflict_' + name, [obj['note_small']],
                        flags=['--just-symbols=' + str(obj[name])], success=False,
                        fragments=['AArch64 PAuth'])
        runner.link('gnu_donor_full_width', [obj['plain_before']],
                    flags=['--just-symbols=' + str(obj['attrs_wide'])], expected=WIDE)
        runner.link('gnu_donor_invalid_normalized', [obj['invalid_note']],
                    flags=['--just-symbols=' + str(obj['invalid_attrs'])], expected=(0, 0))
        return
    for name in ['schema_bad', 'attrs_wide_b', 'plain_after', 'double', 'required_vendor']:
        flags = ['--just-symbols=' + str(obj[name])]
        runner.link('lld_donor_ignored_' + name, [obj['note_small']], flags=flags, expected=SMALL)
        runner.link('lld_donor_missing_' + name, [obj['note_small']],
                    flags=[*flags, '-z', 'pauth-report=error'], success=False,
                    fragments=['pauth-report:', obj[name].name])
    runner.link('lld_only_donor_marked_no_core', [obj['plain_before']],
                flags=['--just-symbols=' + str(obj['note_small']), '-z', 'pauth-report=error'])


def dso_cases(runner, obj):
    providers = []
    for name, expected in [('schema_bad', (1, 8)), ('plain_after', None)]:
        provider, _ = runner.link('dso_provider_' + name, [obj[name]], expected=expected)
        providers.append(provider)
        for main in ['note_small', 'plain_before']:
            runner.link('dso_independent_' + name + '_' + main, [obj[main], provider],
                        flags=['-z', 'pauth-report=error'], expected=SMALL if main == 'note_small' else None)
    original = providers[0].read_bytes()
    endian = '>' if runner.big else '<'
    phoff = struct.unpack_from(endian + 'Q', original, 32)[0]
    phsize, phnum = struct.unpack_from(endian + 'HH', original, 54)
    header = next(phoff + i * phsize for i in range(phnum)
                  if struct.unpack_from(endian + 'I', original, phoff + i * phsize)[0] == 0x6474e553)
    for case, payload in [('short', note_bytes(SMALL, endian, malformed='short')),
                           ('duplicate', note_bytes(SMALL, endian, duplicate=True))]:
        # The loader note deliberately lives outside all sections. A section
        # note parser alone would incorrectly accept the original valid note.
        data = bytearray(original)
        data.extend(bytes((-len(data)) % 8))
        offset = len(data)
        data.extend(payload)
        struct.pack_into(endian + 'Q', data, header + 8, offset)
        struct.pack_into(endian + 'QQQ', data, header + 32, len(payload), len(payload), 8)
        corrupt = runner.folder / ('loader_' + case + '.so')
        corrupt.write_bytes(data)
        for needed in [False, True]:
            runner.link('dso_loader_' + case + ('_unused' if needed else '_needed'),
                        [obj['plain_before'], *(['--as-needed'] if needed else []), corrupt],
                        success=False, fragments=['PAUTH'])


def partial_replay(runner, obj):
    if runner.reference:
        partial, _ = runner.link('partial_note_wide', [obj['note_wide']], partial=True, expected=WIDE)
        runner.link('partial_note_to_final', [partial], expected=WIDE)
        return
    partial, _ = runner.link('partial_attrs_wide', [obj['attrs_wide']], partial=True,
                             expected=WIDE, output='partial.o')
    inputs, flags = [partial, obj['plain_before']], ['-z', 'pauth-report=warning']
    fresh_a, _ = runner.link('partial_final_fresh_a', inputs, flags=flags, expected=WIDE, warnings=1)
    original = fresh_a.read_bytes()
    retained, _ = runner.link('partial_final_warm_a', inputs, flags=flags, expected=WIDE,
                              warnings=1, retained=True, output='retained.so', null=False)
    assert retained.read_bytes() == original
    runner.link('partial_final_null_a', inputs, flags=flags, expected=WIDE,
                warnings=1, retained=True, output='retained.so', null=True)
    # Rebuild only the partial input, changing high schema bits without moving
    # arguments or weakening cache proofs. Both properties and diagnostics must update.
    runner.link('partial_attrs_wide_b', [obj['attrs_wide_b']], partial=True,
                expected=WIDE_B, output='partial.o')
    retained, _ = runner.link('partial_final_edit_b', inputs, flags=flags, expected=WIDE_B,
                              warnings=1, retained=True, output='retained.so', null=False)
    fresh_b, _ = runner.link('partial_final_fresh_b', inputs, flags=flags, expected=WIDE_B, warnings=1)
    assert fresh_b.read_bytes() == retained.read_bytes() and retained.read_bytes() != original
    runner.link('partial_final_null_b', inputs, flags=flags, expected=WIDE_B,
                warnings=1, retained=True, output='retained.so', null=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate_dir', type=Path)
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--work', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    args.candidate_dir = args.candidate_dir.resolve()
    args.work = (args.work or Path(tempfile.mkdtemp(prefix='bald-pauth-frontend-'))).resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    reference = (args.reference or Path(reference_lld('ld.lld'))).absolute()
    snapshot = json.loads((args.candidate_dir / 'artifacts.json').read_text())
    binaries = {'native': args.candidate_dir / 'bald-elf', 'universal': args.candidate_dir / 'bald'}
    for path in binaries.values():
        assert digest(path) == snapshot['binaries'][path.name]['sha256'], 'immutable candidate was modified'
    report = dict(status='running', candidate_source=snapshot['source'], candidate_profile=snapshot['profile'],
                  candidate_default_features=snapshot['default_features'], candidate_binaries={
        name: dict(path=str(path), sha256=digest(path)) for name, path in binaries.items()},
        reference=str(reference), reference_sha256=digest(reference),
        reference_version=checked([reference, '--version']).stdout.decode().strip(),
        harness_sha256=digest(__file__), cpu_affinity=sorted(os.sched_getaffinity(0)),
        oracle_exceptions=['LLD23 truncates modern attributes to unsigned32',
                           'LLD23 compares invalid note/attribute encodings before normalization'], cases=[],
        destination=args.report or args.work / 'report.json')
    for big in [False, True]:
        obj = fixtures(args.work / ('objects-be' if big else 'objects-le'), big)
        for name, binary in [('reference', reference), *binaries.items()]:
            folder = args.work / name / ('be' if big else 'le')
            if folder.exists():
                shutil.rmtree(folder)
            runner = Runner(name, binary, folder, report, big)
            report['active'] = [name, 'BE' if big else 'LE']
            runner.flush()
            common_cases(runner, obj)
            abi_exceptions(runner, obj)
            required_attribute_cases(runner, obj)
            partial_replay(runner, obj)
            donor_cases(runner, obj)
            dso_cases(runner, obj)
            print(name + (' BE' if big else ' LE') + ': metadata/frontend cases PASS', flush=True)
        for name, binary in binaries.items():
            runner = Runner(name + '-gnu', binary, args.work / (name + '-gnu') / ('be' if big else 'le'), report, big, flavor='gnu')
            donor_cases(runner, obj, gnu=True)
    x86 = object_file(args.work, 'x86', False, x86=True)
    for name, binary in [('reference', reference), *binaries.items()]:
        runner = Runner(name, binary, args.work / name / 'x86', report, False)
        for level in ['warning', 'error']:
            runner.link('x86_guard_' + level, [x86], flags=['-z', 'pauth-report=' + level], success=False,
                        fragments=['only supported', 'aarch64'])
        runner.link('x86_none_allowed', [x86], flags=['-z', 'pauth-report=none'], warnings=0)
    report['status'], report['active'] = 'passed', None
    runner.flush()
    print(f"PAuth frontend pipeline: {len(report['cases'])} whole-link invocations PASS; report {report['destination']}", flush=True)


if __name__ == '__main__':
    main()
