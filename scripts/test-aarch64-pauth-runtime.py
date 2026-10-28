#!/usr/bin/env python3
"""Execute AArch64 PAuth ABI static-startup fixtures with real QEMU PAC/AUT.

The platform contract follows Arm PAUTHABI's Static Linking section: linker
script boundaries identify runtime relocation tables. No host dynamic loader
is used. Pinned LLD23 covers the common local-pointer subset; absolute, weak
NULL and signed IFUNC corrections are ABI controls for Bald only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import shutil
import struct
import subprocess
import tempfile

from correctness_elf_support import Elf
from reference_lld import reference_lld

AUTH_ABS64, AUTH_RELATIVE, AUTH_IRELATIVE = 580, 1041, 1044
LOAD_BASE = 0x400000
FIXTURE = Path(__file__).with_name('fixtures') / 'aarch64-pauth-runtime.S'
CORE_NOTE = '''.section .note.gnu.property,"a",%note
.p2align 3
.word 4,24,5
.asciz "GNU"
.word 0xc0000001,16
.xword 1,1
'''


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            value.update(block)
    return value.hexdigest()


def checked(command, *, cwd=None, env=None, expect=0):
    result = subprocess.run(list(map(str, command)), cwd=cwd, env=env,
                            capture_output=True, timeout=90)
    if result.returncode != expect:
        raise AssertionError((list(map(str, command)), result.returncode,
                              result.stdout.decode(errors='replace'),
                              result.stderr.decode(errors='replace')))
    return result


def immediate(register, value):
    value &= (1 << 64) - 1
    return '\n'.join(f'mov{"z" if shift == 0 else "k"} {register}, #{(value >> shift) & 65535}, lsl #{shift}'
                     for shift in [0, 16, 32, 48])


def slots(expanded):
    result = []
    for index in range(96):
        key = index % 4
        div = 0 if index % 8 < 4 else (0x8000 if index & 16 else 0x1234) + index
        address = bool(index % 16 >= 8)
        result.append(dict(name=f'auth_slot_{index:03}', key=key, div=div, address=address,
                           target='client_function' if key < 2 else 'client_data',
                           addend=0, kind='function' if key < 2 else 'data'))
    # An AUTH_RELATIVE addend outside signed32 must stay in RELA even when packed.
    result.append(dict(name='auth_far', key=3, div=0xffff, address=True,
                       target='client_data', addend=0x80000000, kind='raw'))
    if expanded:
        result += [dict(name='auth_absolute', key=2, div=0x4321, address=True,
                        target='absolute_value', addend=7, kind='absolute'),
                   dict(name='auth_ifunc', key=0, div=0x6543, address=True,
                        target='indirect_function', addend=0, kind='ifunc')]
        for key in range(4):
            for address in [False, True]:
                for index, addend in enumerate([0, 17, -7, 0x80000000, -0x80000001, -(1 << 63), (1 << 63) - 1]):
                    result.append(dict(name=f'auth_weak_{key}_{int(address)}_{index}', key=key,
                                       div=0x9876, address=address, target='weak_value',
                                       addend=addend, kind='weak'))
    return result


def source(expanded, pie):
    places = slots(expanded)
    checks, data = [], ['.section .data.auth,"aw",%progbits', '.p2align 3']
    for slot in places:
        name, key, div = slot['name'], slot['key'], slot['div']
        schema = int(slot['address']) << 63 | key << 60 | div << 32
        data += [f'.globl {name}', f'{name}: .quad {schema}',
                 f'.reloc .-8,R_AARCH64_ABS64,{slot["target"]}+{slot["addend"]}']
        checks += [f'adrp x2,{name}', f'add x2,x2,:lo12:{name}', 'ldr x0,[x2]']
        if slot['kind'] == 'weak':
            checks += [immediate('x4', slot['addend']), 'cmp x0,x4', 'b.ne .Lfail']
            continue
        if slot['address']:
            checks += ['mov x1,x2' if div == 0 else 'and x1,x2,#0x0000ffffffffffff']
            if div:
                checks += [f'movk x1,#{div},lsl #48']
        else:
            checks += [f'movz x1,#{div}']
        checks += [f'aut{["ia", "ib", "da", "db"][key]} x0,x1']
        if slot['kind'] == 'absolute':
            checks += [immediate('x4', 0x12345678 + slot['addend'])]
        else:
            target = 'client_function' if slot['kind'] == 'ifunc' else slot['target']
            checks += [f'adrp x4,{target}', f'add x4,x4,:lo12:{target}']
            if slot['addend']:
                checks += [immediate('x9', slot['addend']), 'add x4,x4,x9']
        checks += ['cmp x0,x4', 'b.ne .Lfail']
        if slot['kind'] in ('function', 'ifunc'):
            checks += ['blr x0', 'cmp x0,x28', 'b.ne .Lfail']
        elif slot['kind'] == 'data':
            checks += ['ldr x0,[x0]', 'ldr x9,[x4]', 'cmp x0,x9', 'b.ne .Lfail']
    code = f'.equ LINK_BASE,{0 if pie else LOAD_BASE}\n' + FIXTURE.read_text()
    code = code.replace('    // CHECKS', '\n'.join(checks))
    if expanded:
        code += '''\n.globl absolute_value
.set absolute_value,0x12345678
.weak weak_value
.text
.globl indirect_function
.hidden indirect_function
.type indirect_function,%gnu_indirect_function
indirect_function:
adrp x0,client_function
add x0,x0,:lo12:client_function
ret
'''
    return code + '\n' + '\n'.join(data) + '\n' + CORE_NOTE, places


def patch_auth(object_path):
    image = Elf(object_path)
    data = bytearray(image.data)
    names = {index: name for name, header in image.sections.items()
             for index, candidate in enumerate(image.headers) if header is candidate}
    changed = 0
    for row in image.headers:
        if row[1] != 4 or names.get(row[7]) != '.data.auth':
            continue
        for at in range(row[4], row[4] + row[5], 24):
            info = struct.unpack_from('<Q', data, at + 8)[0]
            assert info & 0xffffffff == 257, info
            struct.pack_into('<Q', data, at + 8, (info & ~0xffffffff) | AUTH_ABS64)
            changed += 1
    assert changed >= 97, changed
    object_path.write_bytes(data)


def corpus(folder, expanded, pie, payload='A'):
    folder.mkdir(parents=True, exist_ok=True)
    assembly, places = source(expanded, pie)
    (folder / 'runtime.s').write_text(assembly)
    checked(['clang', '--target=aarch64-linux-gnu', '-c', 'runtime.s', '-o', 'runtime.o'], cwd=folder)
    patch_auth(folder / 'runtime.o')
    payload_object(folder, payload)
    base = 0 if pie else LOAD_BASE
    (folder / 'runtime.ld').write_text(f'''ENTRY(_start)
PHDRS {{ rx PT_LOAD FILEHDR PHDRS FLAGS(5); rw PT_LOAD FLAGS(6); }}
SECTIONS {{
  __image_base = {base};
  . = {base} + SIZEOF_HEADERS;
  .text : {{ *(.text*) }} :rx
  .note.gnu.property : {{ *(.note.gnu.property) }} :rx
  .rodata : {{ *(.rodata*) }} :rx
  .rela.dyn : {{ __rela_start = .; *(.rela.dyn) __rela_end = .; }} :rx
  .relr.auth.dyn : {{ __auth_relr_start = .; *(.relr.auth.dyn) __auth_relr_end = .; }} :rx
  . = ALIGN(0x1000);
  .data : {{ *(.data*) }} :rw
  .dynamic : {{ *(.dynamic) }} :rw
  .dynsym : {{ *(.dynsym) }} :rw
  .dynstr : {{ *(.dynstr) }} :rw
  .gnu.hash : {{ *(.gnu.hash) }} :rw
  .hash : {{ *(.hash) }} :rw
  .bss : {{ *(.bss*) *(COMMON) }} :rw
  /DISCARD/ : {{ *(.comment) *(.note.GNU-stack) }}
}}
''')
    return places


def payload_object(folder, payload):
    code_prefix = '.inst 0xd503201f' if payload == 'C' else ''
    data_prefix = '.quad 0x76543210' if payload == 'C' else ''
    (folder / 'payload.s').write_text(f'''.text
.p2align 2
.globl client_function
.hidden client_function
.type client_function,%function
{code_prefix}
client_function: mov w0,#{ord(payload)}
ret
.data
.p2align 3
.globl client_data
.hidden client_data
{data_prefix}
client_data: .quad 0x123456789abcdef
''' + CORE_NOTE)
    checked(['clang', '--target=aarch64-linux-gnu', '-c', 'payload.s', '-o', 'payload.o'], cwd=folder)


def records(image):
    return [row for header in image.headers if header[1] == 4 and header[2] & 2
            for row in struct.iter_unpack('<QQq', image.section_bytes(header))]


def relr_places(image):
    section = image.sections.get('.relr.auth.dyn')
    if not section:
        return [], []
    words = [x[0] for x in struct.iter_unpack('<Q', image.section_bytes(section))]
    result, base = [], 0
    for word in words:
        if word & 1:
            result.extend(base + 8 * bit for bit in range(63) if word & (2 << bit))
            base += 63 * 8
        else:
            result.append(word)
            base = word + 8
    return words, result


def inspect(path, places, packed, expanded):
    image = Elf(path)
    assert image.data[4:6] == bytes([2, 1]), 'requires ELF64LE'
    assert not any(p[0] == 3 for p in image.segments), 'custom startup must have no PT_INTERP'
    note = image.section_bytes(image.sections['.note.gnu.property'])
    assert struct.unpack_from('<III', note) == (4, 24, 5) and note[12:16] == b'GNU\0', note
    assert struct.unpack_from('<IIQQ', note, 16) == (0xc0000001, 16, 1, 1), note
    symbols, relas = image.symbols(), records(image)
    words, compressed = relr_places(image)
    relative = {r[0] for r in relas if r[1] == AUTH_RELATIVE}
    expected = {symbols[s['name']][0] for s in places if s['kind'] not in ('absolute', 'weak', 'ifunc')}
    assert relative | set(compressed) == expected, (relas, compressed, expected)
    assert not relative & set(compressed), 'duplicate RELA/RELR destination'
    far = symbols['auth_far'][0]
    assert far in relative and far not in compressed, 'out-of-range signed32 addend must remain RELA'
    if packed:
        section = image.sections['.relr.auth.dyn']
        assert (section[1], section[9]) == (0x70000004, 8), ('AUTH_RELR section type/entsize', section)
        assert (symbols['__auth_relr_start'][0], symbols['__auth_relr_end'][0]) == (section[3], section[3] + section[5]), ('stale script AUTH_RELR boundaries', section, symbols['__auth_relr_start'], symbols['__auth_relr_end'])
        assert words and any(word & 1 for word in words), ('missing AUTH_RELR bitmap', words)
        assert len(compressed) == 96, compressed
    else:
        assert not words and len(relative) == 97, (words, relas)
    if expanded:
        absolute, indirect = (symbols[n][0] for n in ('auth_absolute', 'auth_ifunc'))
        assert [r for r in relas if r[0] == absolute] == [(absolute, AUTH_ABS64, 0x12345678 + 7)]
        assert [r for r in relas if r[0] == indirect] == [(indirect, AUTH_IRELATIVE, symbols['indirect_function'][0])]
        for slot in places:
            if slot['kind'] == 'weak':
                place = symbols[slot['name']][0]
                assert not any(r[0] == place for r in relas) and place not in compressed
                assert struct.unpack('<Q', image.bytes_at(place, 8))[0] == slot['addend'] & ((1 << 64) - 1), slot
    dynamic = image.sections.get('.dynamic')
    tags = dict(struct.iter_unpack('<QQ', image.section_bytes(dynamic))) if dynamic else {}
    if packed and tags:
        section = image.sections['.relr.auth.dyn']
        assert (tags[0x70000012], tags[0x70000011], tags[0x70000013]) == (section[3], section[5], 8)
    return dict(authenticated_pointer_count=len(places), elf_type=struct.unpack_from('<H', image.data, 16)[0],
                auth_rela=len(relas), auth_relr_places=len(compressed), auth_relr_words=len(words),
                auth_relr_tags=all(tag in tags for tag in (0x70000011, 0x70000012, 0x70000013)),
                sha256=hashlib.sha256(image.data).hexdigest())


def execute(qemu, path, payload):
    result = checked([qemu, '-cpu', 'max', path])
    assert result.stdout == (payload + '\n').encode(), result.stdout


def corrupt_controls(qemu, path, places):
    image, original = Elf(path), path.read_bytes()
    symbols = image.symbols()
    controls = []
    for label, mask in [('key', 1 << 60), ('discriminator', 1 << 32), ('address_diversity', 1 << 63)]:
        data = bytearray(original)
        for slot in places[:16]:
            address = symbols[slot['name']][0]
            segment = next(p for p in image.segments if p[0] == 1 and p[3] <= address < p[3] + p[5])
            at = segment[2] + address - segment[3]
            struct.pack_into('<Q', data, at, struct.unpack_from('<Q', data, at)[0] ^ mask)
        changed = path.with_name(path.name + '.wrong-' + label)
        changed.write_bytes(data)
        result = subprocess.run([str(qemu), '-cpu', 'max', str(changed)], capture_output=True, timeout=30)
        # Failed AUT may branch to the fixture's failure exit, or trap on a
        # CPU implementing faulting authentication. Both reject the pointer.
        assert result.returncode in (1, -signal.SIGILL, -signal.SIGSEGV) and not result.stdout, (label, result.returncode, result.stdout, result.stderr)
        controls.append(dict(schema=label, status=result.returncode))
    return controls


def linked(binary, folder, packed, pie, *, candidate=False, cache=False, output='out'):
    flags = ['--build-id=none', '--no-relax', '--no-dynamic-linker', '-T', 'runtime.ld']
    if pie:
        flags += ['-pie']
    else:
        flags += ['-static']
    if packed:
        flags += ['-z', 'pack-relative-relocs']
    if candidate:
        flags += ['--no-fork', '--threads=1', '--stats', '--incremental', '--spare-program-headers=4']
    env = dict(os.environ, BALD_CACHE=str(folder / 'cache') if cache else 'off')
    result = checked([binary, *flags, 'runtime.o', 'payload.o', '-o', output], cwd=folder, env=env)
    return folder / output, result.stderr.decode(errors='replace')


def candidate_replays(binary, folder, packed, pie, places, expanded, qemu):
    rows = []
    cold_bytes = (folder / 'out').read_bytes()
    for route, payload in [('warm', 'A'), ('null', 'A'), ('edit', 'B'), ('edited-null', 'B'), ('grow', 'C'), ('grown-null', 'C')]:
        if route in ('edit', 'grow'):
            payload_object(folder, payload)
        path, stderr = linked(binary, folder, packed, pie, candidate=True, cache=True)
        actual_null = bool(re.search(r'(^|\n)bald:\s+null[- ]link:\s+', stderr))
        assert actual_null == (route in ('null', 'edited-null', 'grown-null')), (route, 'unexpected actual route', stderr)
        summary = inspect(path, places, packed, expanded)
        before = path.read_bytes()
        execute(qemu, path, payload)
        assert path.read_bytes() == before, 'startup must not modify the ELF file'
        if route in ('warm', 'null'):
            assert before == cold_bytes, (route, 'retained output differs from cold')
        if route in ('edit', 'grow'):
            assert before != cold_bytes, 'edit did not change output'
            fresh, fresh_stderr = linked(binary, folder, packed, pie, candidate=True, output='fresh')
            assert fresh.read_bytes() == before, ('edit differs from fresh full link', stderr, fresh_stderr)
            execute(qemu, fresh, payload)
        rows.append(dict(route=route, actual_null=actual_null, actual_patch='patch-link:' in stderr, payload=payload, runtime_stdout=payload+'\n', stderr=stderr, **summary))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path, nargs='?')
    parser.add_argument('--reference', type=Path)
    parser.add_argument('--candidate-source', help='full source commit; checked against snapshot manifest when available')
    parser.add_argument('--work', type=Path)
    parser.add_argument('--report', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--only', help='substring filter, for focused diagnosis')
    args = parser.parse_args()
    # Wrong-schema controls intentionally fault on CPUs with FEAT_FPAC.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    args.work = (args.work or Path(tempfile.mkdtemp(prefix='bald-pauth-runtime-'))).resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    qemu = args.qemu or shutil.which('qemu-aarch64') or shutil.which('qemu-aarch64-static')
    assert qemu, 'qemu-aarch64 or qemu-aarch64-static is required'
    reference = (args.reference or Path(reference_lld('ld.lld'))).absolute()
    snapshot = None
    manifest = args.candidate.parent / 'artifacts.json' if args.candidate else None
    if manifest and manifest.exists():
        snapshot = json.loads(manifest.read_text())
        expected = snapshot['binaries'][args.candidate.name]['sha256']
        assert digest(args.candidate) == expected, 'candidate differs from immutable snapshot manifest'
        if args.candidate_source:
            assert snapshot['source'] == args.candidate_source, 'candidate source claim disagrees with manifest'
    source = args.candidate_source or (snapshot['source'] if snapshot else None)
    destination = args.report or args.work / 'report.json'
    report = dict(status='running', reference=str(reference), reference_sha256=digest(reference),
                  reference_version=checked([reference, '--version']).stdout.decode().strip(),
                  candidate=str(args.candidate.resolve()) if args.candidate else None,
                  candidate_sha256=digest(args.candidate) if args.candidate else None,
                  candidate_source=source,
                  candidate_profile=snapshot.get('profile') if snapshot else None,
                  candidate_manifest_sha256=digest(manifest) if snapshot else None,
                  harness_sha256=digest(__file__), startup_fixture_sha256=digest(FIXTURE),
                  cpu_affinity=sorted(os.sched_getaffinity(0)),
                  qemu=str(qemu), qemu_version=checked([qemu, '--version']).stdout.decode().splitlines()[0], cpu='max',
                  startup_contract='Arm PAUTHABI Static Linking; custom signing startup; no host dynamic loader',
                  weak_data_contract=dict(nonpreemptible='unsigned addend modulo 2^64; no AUTH or RELR record',
                                          llvm='https://github.com/llvm/llvm-project/pull/194636',
                                          arm='https://github.com/ARM-software/abi-aa/pull/391'),
                  reference_exceptions=[
                      'LLD23 uses AUTH_RELATIVE for SHN_ABS; ABI requires AUTH_ABS64 symbol zero without load bias',
                      'LLD23 signs statically undefined weak addends; merged LLVM PR194636 and Arm PR391 clarification require the unsigned addend',
                      'LLD23 signs the IFUNC PLT address; ABI requires AUTH_IRELATIVE of the original resolver'],
                  cases=[])
    for pie in [False, True]:
        for packed in [False, True]:
            for arm in ['reference-common', 'candidate-common', 'candidate-abi']:
                if arm.startswith('candidate') and args.candidate is None:
                    continue
                name = f'{arm}-{"pie" if pie else "exec"}-{"packed" if packed else "rela"}'
                if args.only and args.only not in name:
                    continue
                report['active_case'] = name
                destination.write_text(json.dumps(report, indent=2) + '\n')
                folder = args.work / name
                cache = folder / 'cache'
                if cache.is_symlink():
                    cache.unlink()
                elif cache.exists():
                    shutil.rmtree(cache)
                places = corpus(folder, arm.endswith('-abi'), pie)
                if arm == 'reference-common':
                    binary = reference
                else:
                    binary = folder / 'ld.lld'
                    if binary.is_symlink():
                        binary.unlink()
                    binary.symlink_to(args.candidate.resolve())
                path, stderr = linked(binary, folder, packed, pie, candidate=arm.startswith('candidate'))
                assert not re.search(r'(^|\n)bald:\s+null[- ]link:\s+', stderr), ('cold route unexpectedly null', stderr)
                summary = inspect(path, places, packed, arm.endswith('-abi'))
                execute(qemu, path, 'A')
                controls = corrupt_controls(qemu, path, places)
                report['cases'].append(dict(name=name, route='cold', runtime_stdout='A\n', **summary, corrupt_controls=controls, stderr=stderr))
                if arm.startswith('candidate'):
                    for replay in candidate_replays(binary, folder, packed, pie, places, arm.endswith('-abi'), qemu):
                        report['cases'].append(dict(name=name, **replay))
                destination.write_text(json.dumps(report, indent=2) + '\n')
                checks = 'runtime and corrupted-schema' if arm == 'reference-common' else 'runtime, replay and corrupted-schema'
                print(name + ': ' + checks + ' controls PASS', flush=True)
    report['status'] = 'passed'
    report['active_case'] = None
    destination.write_text(json.dumps(report, indent=2) + '\n')
    print(f'Report: {destination}', flush=True)


if __name__ == '__main__':
    main()
