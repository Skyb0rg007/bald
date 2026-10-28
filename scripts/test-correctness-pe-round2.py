#!/usr/bin/env python3
"""Scoped round-2 PE driver regressions, compared with pinned LLD and GNU ld.

Run with the shipping bald path. --record records each outcome without
stopping, allowing the exact same witnesses to expose an untouched baseline.
"""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from reference_lld import reference_lld_dir

parser = argparse.ArgumentParser()
parser.add_argument('bald', type=Path)
parser.add_argument('--record', action='store_true')
args = parser.parse_args()
binary = args.bald.resolve()
records = []
refs = reference_lld_dir()
env = dict(os.environ, BALD_CACHE='off')


def run(cmd, cwd, **kw):
    return subprocess.run([str(x) for x in cmd], cwd=cwd, env=env, capture_output=True, **kw)


def image(path):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional_size = struct.unpack_from('<H', data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from('<H', data, opt)[0]
    sections = []
    for i in range(count):
        at = opt + optional_size + i * 40
        name = data[at:at + 8].rstrip(b'\0')
        size, rva, raw_size, raw = struct.unpack_from('<4I', data, at + 8)
        chars = struct.unpack_from('<I', data, at + 36)[0]
        sections.append((name.decode(), size, rva, chars, data[raw:raw + raw_size]))
    sizes = struct.unpack_from('<4Q' if magic == 0x20b else '<4I', data, opt + 72)
    return dict(entry=struct.unpack_from('<I', data, opt + 16)[0],
                versions=struct.unpack_from('<6H', data, opt + 40), sizes=sizes,
                subsystem=struct.unpack_from('<H', data, opt + 68)[0],
                chars=struct.unpack_from('<H', data, pe + 22)[0], sections=sections)


def fact(path, selector):
    if selector == 'implib':
        assert not path.exists(), 'definition-only mode must not emit an image'
        data = path.with_suffix('.lib').read_bytes()
        members = []
        at = 8
        while at < len(data):
            size = int(data[at + 48:at + 58])
            payload = data[at + 60:at + 60 + size]
            if payload[:4] == b'\0\0\xff\xff':
                ordinal, flags = struct.unpack_from('<HH', payload, 16)
                name = payload[20:].split(b'\0')[0].decode()
                members.append((name, ordinal, flags))
            at += 60 + size + (size & 1)
        return sorted(members)
    info = image(path)
    if selector == 'headers':
        return {key: info[key] for key in ('entry', 'versions', 'sizes', 'subsystem')}
    if selector == 'entry':
        return info['entry']
    if selector == 'versions':
        return info['versions']
    if selector == 'dll':
        return bool(info['chars'] & 0x2000)
    if selector == 'sections':
        return [(s[0], s[1], s[3] & 0xe00000e0) for s in info['sections']]
    if selector == 'personalities':
        text = next(s[4][:s[1]] for s in info['sections'] if s[0] == '.text')
        return [bytes.fromhex('b82a000000c3') in text, bytes.fromhex('b809000000c3') in text]
    if selector == 'data':
        return [(s[0],s[1],s[3] & 0xe00000e0,s[4][:s[1]].hex()) for s in info['sections'] if s[0] == '.data']
    if selector == 'foo':
        return sorted((s[1],s[3] & 0xe00000e0,s[4][:s[1]].hex()) for s in info['sections'] if s[0] == '.foo')
    if selector == 'long':
        return [s[0] for s in info['sections'] if s[0].startswith('.data')]
    if selector == 'text':
        return next((s[4][:s[1]].hex() for s in info['sections'] if s[0] == '.text'), None)
    if selector == 'pdb':
        out = subprocess.check_output(['llvm-readobj', '--coff-debug-directory', path], text=True)
        return next(x.strip() for x in out.splitlines() if 'PDBFileName:' in x)
    if selector == 'resources':
        out = subprocess.check_output(['llvm-readobj', '--coff-resources', path], text=True)
        return [x.strip() for x in out.splitlines() if x.strip().startswith('Language:')]
    if selector == 'itest':
        return next(s[4][:s[1]].hex() for s in info['sections'] if s[0] == '.itest')
    if selector == 'imports':
        out = subprocess.check_output(['llvm-readobj', '--coff-imports', path], text=True)
        return sorted(x.strip() for x in out.splitlines() if x.strip().startswith('Symbol:'))
    if selector == 'exports':
        out = subprocess.check_output(['llvm-readobj', '--coff-exports', path], text=True)
        return sorted(x.strip() for x in out.splitlines() if x.strip().startswith('Name:'))
    if selector == 'labels':
        out = subprocess.check_output(['x86_64-w64-mingw32-nm', path], text=True)
        return any(x.endswith(' l1') for x in out.splitlines())
    raise ValueError(selector)


with tempfile.TemporaryDirectory(prefix='bald-pe-round2-') as tmp:
    root = Path(tmp)
    candidates = root / 'candidate'
    candidates.mkdir()
    for mode in ('ld', 'ld.lld', 'lld-link'):
        (candidates / mode).symlink_to(binary)

    def assemble(name, source, triple='x86_64-windows-msvc'):
        src = root / (name + '.s')
        obj = root / (name + '.obj')
        src.write_text(source)
        result = run(['llvm-mc', '-triple=' + triple, '-filetype=obj', src, '-o', obj], root)
        assert result.returncode == 0, result.stderr.decode()
        return obj

    def pair(fid, mode, flags, selector=None, expected_success=True):
        ref = 'x86_64-w64-mingw32-ld' if mode == 'ld' else refs / mode
        observations = []
        for index, tool in enumerate((candidates / mode, ref)):
            # Separate directories make default library/PDB output independent.
            output = root / f'{fid}-{mode}-{index}.exe'
            command = [tool, *flags, ('/out:' + str(output))] if mode == 'lld-link' else [tool, *flags, '-o', output]
            result = run(command, root)
            success = result.returncode == 0
            value = fact(output, selector) if success and selector else None
            if selector == 'pdb' and value:
                value = value.replace(f'{fid}-{mode}-{index}', 'OUTPUT')
            observations.append(dict(success=success, value=value, stderr=result.stderr.decode(errors='replace')))
        if fid == 'F847' and not args.record:
            assert all('4099' not in row['stderr'] for row in observations), observations
        okay = (observations[0]['success'] == observations[1]['success'] == expected_success and observations[0]['value'] == observations[1]['value'])
        records.append(dict(id=fid, mode=mode, passed=okay, observations=observations))
        if not args.record:
            assert okay, json.dumps(records[-1], indent=2)

    entry = assemble('entry', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n')
    drectve = assemble('drectve', '.text\n.globl mainCRTStartup,foo\nmainCRTStartup: ret\nfoo: nop\nret\n.section .drectve,"yn"\n.ascii " -entry:foo -subsystem:windows -stack:0x300000,0x2000"\n')
    pair('F745', 'ld.lld', ['-m', 'i386pep', drectve], 'headers')
    (root / 'wrap.c').write_text('int foo(void){return 1;} int __wrap_foo(void){return 2;} int mainCRTStartup(void){return foo();}\n')
    wrap = root / 'wrap.obj'
    subprocess.run(['clang', '--target=x86_64-windows-msvc', '-O0', '-c', root / 'wrap.c', '-o', wrap], check=True)
    pair('F746', 'ld.lld', ['-m', 'i386pep', wrap, '--wrap=foo'], 'text')
    dll_obj = assemble('dll', '.text\n.globl df\ndf: ret\n')
    dll = root / 'provider.dll'
    result = run([refs / 'lld-link', '/dll', '/noentry', '/export:df', dll_obj, '/out:' + str(dll)], root)
    assert result.returncode == 0, result.stderr.decode()
    dll_user = assemble('dll-user', '.text\n.globl mainCRTStartup\nmainCRTStartup: call df\nret\n')
    pair('F747', 'lld-link', ['-lldmingw', '/entry:mainCRTStartup', '/subsystem:console', dll_user, dll])
    pers = assemble('pers', '.section .text$main,"xr"\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .text$pers,"xr",discard,__gxx_personality_v0\n.globl __gxx_personality_v0\n__gxx_personality_v0: movl $42,%eax\nret\n.section .text$r,"xr",discard,rust_eh_personality\n.globl rust_eh_personality\nrust_eh_personality: movl $9,%eax\nret\n')
    pair('F748', 'ld.lld', ['-m', 'i386pep', '--gc-sections', pers], 'personalities')
    pair('F748', 'lld-link', ['-lldmingw', '/entry:mainCRTStartup', '/subsystem:console', '-opt:ref', pers], 'personalities')
    for flags in (['--subsystem=windows', '--major-subsystem-version=7'], ['--major-subsystem-version=7', '--subsystem=windows'], ['--minor-subsystem-version=2', '--subsystem=console:7.1', '--subsystem=windows'], ['--subsystem=windows:7.1']):
        pair('F750', 'ld.lld', ['-m', 'i386pep', '-e', 'mainCRTStartup', entry, *flags], 'versions')
    arm = assemble('arm', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n', 'aarch64-windows-msvc')
    pair('F751', 'ld.lld', ['-m', 'arm64pe', '--disable-dynamicbase', arm])
    aliases = assemble('aliases', '.text\n.globl mainCRTStartup,cc\nmainCRTStartup: call aa\nret\ncc: ret\n.section .drectve,"yn"\n.ascii " -alternatename:aa=bb -alternatename:bb=cc"\n')
    pair('F752', 'ld.lld', ['-m', 'i386pep', aliases], expected_success=False)
    comdats = {}
    for name, choice, data in [('e1','same_contents','1'),('e2','same_contents','2'),('a1','discard','5'),('l1','largest','1'),('l2','largest','1,2')]:
        comdats[name] = assemble(name, f'.section .data$sv,"dw",{choice},sv\n.globl sv\nsv: .long {data}\n')
    for first, second in [('e1','e2'), ('a1','e1'), ('l1','l2')]:
        pair('F753', 'ld', ['-m', 'i386pep', entry, comdats[first], comdats[second]], 'data')
    libobj = assemble('libobj', '.text\n.globl lf\nlf: ret\n')
    subprocess.run(['llvm-ar', 'rcs', root / 'libfoo.a', libobj], check=True)
    default = assemble('default', '.text\n.globl mainCRTStartup\nmainCRTStartup: call lf\nret\n.section .drectve,"yn"\n.ascii " -defaultlib:foo"\n')
    pair('F754', 'lld-link', ['/entry:mainCRTStartup', '/subsystem:console', default], expected_success=False)
    pair('F754', 'lld-link', ['-lldmingw', '/entry:mainCRTStartup', '/subsystem:console', default])
    for mode in ('ld', 'ld.lld'):
        pdb = root / 'sub' / (mode + '.pdb')
        pdb.parent.mkdir(exist_ok=True)
        pair('F755', mode, ['-m', 'i386pep', entry, '--pdb=sub/' + mode + '.pdb'], 'pdb')
    manifests = []
    for name, language, xml in [('neutral', '0,0', '<assembly/>'), ('specific', '9,1', '<assembly><x/></assembly>')]:
        (root / (name + '.xml')).write_text(xml)
        rc = root / (name + '.rc')
        rc.write_text(f'LANGUAGE {language}\n1 24 "{name}.xml"\n')
        obj = root / (name + '.o')
        result = run(['x86_64-w64-mingw32-windres', rc, '-o', obj], root)
        assert result.returncode == 0, result.stderr.decode()
        manifests.append(obj)
    pair('F756', 'ld.lld', ['-m', 'i386pep', entry, *manifests], 'resources')
    pair('F756', 'lld-link', ['-lldmingw', '/entry:mainCRTStartup', '/subsystem:console', entry, *manifests], 'resources')
    # Host GNU ld crashes on this resource merge, so check its no-cleanup
    # policy independently without treating that crash as a valid oracle.
    resource_output = root / 'gnu-resources.exe'
    result = run([candidates / 'ld', '-m', 'i386pep', entry, *manifests, '-o', resource_output], root)
    assert result.returncode == 0, result.stderr.decode()
    assert fact(resource_output, 'resources') == ['Language: (ID 0) [', 'Language: (ID 1033) [']
    (root / 'import-ir.c').write_text('__declspec(dllimport) int foo(int); int entry(void){return foo(2);}')
    (root / 'definition-ir.c').write_text('int foo(int x){return x*10;}')
    bitcodes = []
    for name in ('import-ir', 'definition-ir'):
        obj = root / (name + '.obj')
        subprocess.run(['clang', '--target=x86_64-windows-msvc', '-O2', '-flto', '-c', root / (name + '.c'), '-o', obj], check=True)
        bitcodes.append(obj)
    for order in (bitcodes, list(reversed(bitcodes))):
        pair('F765', 'lld-link', ['/nodefaultlib', '/entry:entry', '/subsystem:console', *order])
    cdecl = assemble('cdecl-dll', '.text\n.globl _DllMainCRTStartup\n_DllMainCRTStartup: movl $1,%eax\nret\n', 'i686-windows-gnu')
    pair('F749', 'ld.lld', ['-m', 'i386pe', '--shared', cdecl], 'entry')
    pair('F749', 'lld-link', ['-lldmingw', '/dll', '/noimplib', cdecl], 'entry')
    for symbol in ('_incl@4', '@incl@4', 'incl', 'incl@4'):
        caller = assemble('stdcall-call' + str(len(records)), f'.text\n.globl _mainCRTStartup\n_mainCRTStartup: call {symbol}\nret\n', 'i686-windows-gnu')
        callee = assemble('stdcall-callee', '.text\n.globl _incl\n_incl: movl $7,%eax\nret\n', 'i686-windows-gnu')
        subprocess.run(['llvm-ar', 'rcs', root / 'cdecl.lib', callee], check=True)
        pair('F775', 'ld.lld', ['-m', 'i386pe', caller, root / 'cdecl.lib'])
        pair('F775', 'lld-link', ['-lldmingw', '/entry:mainCRTStartup', '/subsystem:console', caller, root / 'cdecl.lib'])
    import_only = root / 'import-only.def'
    import_only.write_text('LIBRARY only.dll\nEXPORTS\nfa @1\nfb @2 NONAME\ndv DATA\n')
    pair('F774', 'lld-link', ['/machine:x64', '/def:' + str(import_only)], 'implib')
    pair('F774', 'lld-link', ['/machine:x86', '/def:' + str(import_only)], 'implib')
    for triple, arch in [('i686-windows-msvc', 'x86'), ('aarch64-windows-msvc', 'arm64')]:
        sdk_main = assemble('sdk-main-' + arch, '.text\n.globl ' + ('_main' if arch == 'x86' else 'main') + '\n' + ('_main' if arch == 'x86' else 'main') + ': ret\n', triple)
        sdk_lib = assemble('sdk-lib-' + arch, '.text\n.globl ' + ('_sdk_fn' if arch == 'x86' else 'sdk_fn') + '\n' + ('_sdk_fn' if arch == 'x86' else 'sdk_fn') + ': ret\n', triple)
        libdir = root / ('sdk-' + arch) / 'VC' / 'Tools' / 'MSVC' / '1.0' / 'lib' / arch
        libdir.mkdir(parents=True)
        subprocess.run(['llvm-ar', 'rcs', libdir / 'sdk.lib', sdk_lib], check=True)
        pair('F838', 'lld-link', ['/winsysroot:' + str(root / ('sdk-' + arch)), '/defaultlib:sdk', '/safeseh:no', '/entry:main', '/subsystem:console', sdk_main])
    duplicate = assemble('duplicate-import', '.text\n.globl other,df\nother: ret\ndf: ret\n')
    subprocess.run(['llvm-ar', 'rcs', root / 'duplicate.lib', duplicate], check=True)
    caller = assemble('duplicate-caller', '.text\n.globl mainCRTStartup\nmainCRTStartup: call df\ncall other\nret\n')
    pair('F841-order-control', 'lld-link', ['/entry:mainCRTStartup', '/subsystem:console', caller, root / 'provider.lib', root / 'duplicate.lib'])
    pair('F841', 'lld-link', ['/entry:mainCRTStartup', '/subsystem:console', '/opt:noref', caller, root / 'provider.lib', root / 'duplicate.lib'], expected_success=False)
    caller_slot = assemble('duplicate-slot-caller', '.text\n.globl mainCRTStartup\nmainCRTStartup: call df\ncall other\nret\n.data\n.quad __imp_df\n')
    pair('F841', 'lld-link', ['/entry:mainCRTStartup', '/subsystem:console', caller_slot, root / 'provider.lib', root / 'duplicate.lib'], expected_success=False)
    declaration_yaml = root / 'declaration.yaml'
    declaration_yaml.write_text("""--- !COFF
header:
  Machine: IMAGE_FILE_MACHINE_AMD64
  Characteristics: []
sections:
  - Name: '.itest$2'
    Characteristics: [ IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE ]
    Alignment: 4
    SectionData: '000000000000000000000000'
    Relocations:
      - VirtualAddress: 0
        SymbolName: '.itest$4'
        Type: IMAGE_REL_AMD64_ADDR32NB
      - VirtualAddress: 4
        SymbolName: '.itest$6'
        Type: IMAGE_REL_AMD64_ADDR32NB
  - Name: '.itest$6'
    Characteristics: [ IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE ]
    Alignment: 4
    SectionData: '01000000'
symbols:
  - Name: '.itest$4'
    Value: 3221225536
    SectionNumber: 0
    SimpleType: IMAGE_SYM_TYPE_NULL
    ComplexType: IMAGE_SYM_DTYPE_NULL
    StorageClass: IMAGE_SYM_CLASS_SECTION
  - Name: '.itest$6'
    Value: 3221225536
    SectionNumber: 2
    SimpleType: IMAGE_SYM_TYPE_NULL
    ComplexType: IMAGE_SYM_DTYPE_NULL
    StorageClass: IMAGE_SYM_CLASS_SECTION
...
""")
    declaration = root / 'declaration.obj'
    subprocess.run(['yaml2obj', declaration_yaml, '-o', declaration], check=True)
    pair('F843', 'lld-link', ['/dll', '/noentry', '/subsystem:console', declaration], 'itest')
    safeseh_def = root / 'safeseh.def'
    safeseh_def.write_text('LIBRARY msvcrt.dll\nEXPORTS\n_except_handler3\n')
    subprocess.run(['llvm-lib', '/machine:x86', '/def:' + str(safeseh_def), '/out:' + str(root / 'seh.lib')], check=True)
    seh = assemble('seh', '.def @feat.00; .scl 3; .type 0; .endef\n.set @feat.00, 1\n.text\n.globl _main\n_main: ret\n.safeseh __except_handler3\n', 'i686-windows-msvc')
    pair('F845', 'lld-link', ['/entry:main', '/subsystem:console', '/safeseh', '/opt:noref', seh, root / 'seh.lib'], 'imports')
    compiler_pdb = root / 'compiler.pdb'
    result = run([refs / 'lld-link', '/debug', '/entry:mainCRTStartup', '/subsystem:console', entry, '/out:' + str(root / 'pdb-source.exe'), '/pdb:' + str(compiler_pdb)], root)
    assert result.returncode == 0, result.stderr.decode()
    pdb_bytes = compiler_pdb.read_bytes()
    block_size = struct.unpack_from('<I', pdb_bytes, 32)[0]
    dir_size = struct.unpack_from('<I', pdb_bytes, 44)[0]
    map_block = struct.unpack_from('<I', pdb_bytes, 52)[0]
    dir_count = (dir_size + block_size - 1) // block_size
    dir_blocks = struct.unpack_from('<' + str(dir_count) + 'I', pdb_bytes, map_block * block_size)
    directory = b''.join(pdb_bytes[b * block_size:(b + 1) * block_size] for b in dir_blocks)[:dir_size]
    stream_count = struct.unpack_from('<I', directory)[0]
    stream_sizes = struct.unpack_from('<' + str(stream_count) + 'I', directory, 4)
    page_at = 4 + 4 * stream_count
    info_stream = None
    for index, size in enumerate(stream_sizes):
        count = 0 if size == 0xffffffff else (size + block_size - 1) // block_size
        pages = struct.unpack_from('<' + str(count) + 'I', directory, page_at)
        page_at += count * 4
        if index == 1:
            info_stream = b''.join(pdb_bytes[b * block_size:(b + 1) * block_size] for b in pages)[:size]
    guid = info_stream[12:28]
    age = struct.unpack_from('<I', info_stream, 8)[0]
    recorded_name = b'/missing/original/compiler-input.pdb\0'
    record = struct.pack('<H', 0x1515) + guid + struct.pack('<I', age) + recorded_name
    padding = (-len(record) - 2) % 4
    record += bytes(range(0xf0 + padding, 0xf0, -1))
    section = struct.pack('<IH', 4, len(record)) + record
    (root / 'server-types.bin').write_bytes(section)
    server_obj = assemble('server-types', '.section .debug$T,"dr"\n.incbin "' + str(root / 'server-types.bin') + '"\n')
    renamed_pdb = root / 'renamed-input.pdb'
    compiler_pdb.rename(renamed_pdb)
    pair('F847', 'lld-link', ['/debug', '/entry:mainCRTStartup', '/subsystem:console', entry, server_obj, renamed_pdb])
    pair('F806', 'lld-link', ['/dll', '/noentry', '/entry:missing', entry], expected_success=False)
    for name in ('?main@@YAHXZ', 'main'):
        text = '.text\n.globl mainCRTStartup,dm\nmainCRTStartup: ret\ndm: ret\n'
        text += f'.globl "{name}"\n"{name}": ret\n' if name.startswith('?') else '.weak main\nmain = dm\n'
        main = assemble('main' + str(len(records)), text)
        pair('F836', 'lld-link', [main], 'headers')
    weak = assemble('weak-entry', '.text\n.globl default_entry\ndefault_entry: ret\n.weak entry\nentry = default_entry\n')
    bad = assemble('mangled-entry', '.text\n.globl "?entry@@YAHXZ"\n"?entry@@YAHXZ": call does_not_exist\nret\n')
    subprocess.run(['llvm-ar', 'rcs', root / 'mangled.lib', bad], check=True)
    pair('F837', 'lld-link', ['/subsystem:console', '/entry:entry', weak, root / 'mangled.lib'], 'entry')
    search = root / 'search' / 'relative'
    search.mkdir(parents=True)
    (search / 'main.obj').write_bytes(entry.read_bytes())
    pair('F839', 'lld-link', ['/subsystem:console', '/entry:mainCRTStartup', '/libpath:' + str(search.parent), 'relative/main.obj'])
    debug = assemble('debug', '.text\n.globl main\nmain: ret\n.section .debug_str,"dr"\n.Ls:\n.section .debug_info,"dr"\n.secrel32 .Ls\n')
    pair('F842', 'lld-link', ['/debug:dwarf', '/entry:main', '/subsystem:console', debug])
    info = assemble('info', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .test,"i"\n.long 1\n')
    pair('F844', 'lld-link', ['/entry:mainCRTStartup', '/subsystem:console', info], 'sections')
    excludes = root / 'exclude.def'
    excludes.write_text('LIBRARY e.dll\nEXCLUDE_SYMBOLS\nsym2\n')
    exports = assemble('exports', '.text\n.globl sym1,sym2,mainCRTStartup\nsym1: ret\nsym2: ret\nmainCRTStartup: ret\n')
    pair('F922', 'ld', ['-m', 'i386pep', '-shared', exports, excludes], 'exports')
    zero = assemble('zero', '.section .foo,"b"\n.globl zz\nzz: .space 16\n')
    initialized = assemble('initialized', '.section .foo,"dw"\n.globl foo\nfoo: .long 7,7,7,7\n')
    pair('F923', 'ld', ['-m', 'i386pep', entry, zero, initialized], 'foo')
    library = root / 'library.def'
    library.write_text('LIBRARY foo\nEXPORTS\nmainCRTStartup\n')
    pair('F924', 'ld', ['-m', 'i386pep', entry, library], 'dll')
    long = assemble('long', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .data.very.long,"dw"\n.long 1\n')
    pair('F925', 'ld', ['-m', 'i386pep', long], 'long')
    label = root / 'label.s'
    label.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup: call l1\nret\nl1: ret\n')
    result = run(['x86_64-w64-mingw32-as', label, '-o', root / 'label.o'], root)
    assert result.returncode == 0, result.stderr.decode()
    pair('F926', 'ld', ['-m', 'i386pep', root / 'label.o'], 'labels')

print(json.dumps(records, indent=2))
print(f'{sum(x["passed"] for x in records)}/{len(records)} differential pairs passed')
if not args.record:
    assert all(x['passed'] for x in records)
