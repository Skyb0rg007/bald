#!/usr/bin/env python3
"""Full CLI deep/tagged VFS links with reference and retained-edit checks."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from reference_lld import reference_lld


def entry_code(path, length):
    data = path.read_bytes()
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    size = struct.unpack_from('<H', data, pe + 20)[0]
    entry = struct.unpack_from('<I', data, pe + 40)[0]
    for i in range(count):
        at = pe + 24 + size + i * 40
        _, rva, rawsize, offset = struct.unpack_from('<IIII', data, at + 8)
        if rva <= entry < rva + rawsize:
            return data[offset + entry - rva:offset + entry - rva + length].hex()
    raise AssertionError('entry has no file-backed section')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('bald', type=Path)
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    bald = args.bald.resolve()
    lld = reference_lld('lld-link')
    report = {'bald_sha256': hashlib.sha256(bald.read_bytes()).hexdigest(), 'cases': []}
    with tempfile.TemporaryDirectory(prefix='bald-vfs-repair-') as td:
        root = Path(td)
        candidate = root / 'lld-link'
        candidate.symlink_to(bald)
        def run(argv):
            p = subprocess.run(list(map(str, argv)), cwd=root, capture_output=True, timeout=60)
            return {'argv': list(map(str, argv)), 'rc': p.returncode,
                    'stderr': p.stderr.decode(errors='replace')}
        for arch, target, insn, expected in [
            ('x64', 'x86_64-pc-windows-msvc', 'mov $11, %eax\nret', 'b80b000000c3'),
            ('arm64', 'aarch64-pc-windows-msvc', 'mov w0, #11\nret', '60018052c0035fd6'),
        ]:
            source = root / 'entry.s'
            source.write_text('.text\n.globl mainCRTStartup\nmainCRTStartup:\n' + insn + '\n')
            obj = root / (arch + '.obj')
            assert run(['clang', '--target=' + target, '-c', source, '-o', obj])['rc'] == 0
            mapping = dict(type='file', name='virtual.obj', **{'external-contents': str(obj)})
            variants = []
            for depth in [0, 1, 125, 126, 127, 128, 160, 300]:
                node = dict(mapping, name='entry.obj')
                for _ in range(depth):
                    node = dict(type='directory', name='d', contents=[node])
                variants.append((f'depth-{depth}', json.dumps(dict(version=0, roots=[node])), root.joinpath(*(['d'] * depth), 'entry.obj'), True))
                variants.append((f'unused-depth-{depth}', json.dumps(dict(version=0, roots=[mapping, node])), root / 'virtual.obj', True))
            base = json.dumps(dict(version=0, roots=[mapping]))
            for field, token in [('version', '0'), ('name', json.dumps(mapping['name'])), ('external-contents', json.dumps(str(obj)))]:
                for tag in ['!<tag:yaml.org,2002:str>', '!<tag:yaml.org,2002:int>', '!<foo1>', '!<foo%3Abar>', '!!str', '!!int', '!<str>', '!<foo:bar>', '!<http://foo>', '!<tag:yaml.org,ABCD:str>', '!<!>']:
                    text = base.replace(json.dumps(field) + ': ' + token, json.dumps(field) + ': ' + tag + ' ' + token)
                    variants.append((field + '-' + tag, text, root / 'virtual.obj', tag in ['!!str', '!!int', '!<str>', '!<foo:bar>', '!<http://foo>', '!<tag:yaml.org,ABCD:str>', '!<!>']))
            unused = '{type: file, name: !<tag:yaml.org,2002:str> unused.obj, external-contents: absent.obj}'
            variants.append(('unused-verbatim-tag', 'version: 0\nroots: [' + json.dumps(mapping) + ', ' + unused + ']', root / 'virtual.obj', True))
            after = dict(mapping, name='after.obj')
            truncated = 'version: 0\nroots: [' + json.dumps(mapping) + ', ' + unused + ', ' + json.dumps(after) + ']'
            variants.append(('partial-drops-later-root', truncated, root / 'after.obj', False))
            variants.append(('partial-multiline-entry-rejects', truncated.replace('name: !<', '\n name: !<'), root / 'virtual.obj', False))
            variants.append(('partial-flow-list-newlines', truncated.replace('roots: [', 'roots: [\n').replace(', {', ',\n{'), root / 'virtual.obj', True))
            variants.append(('partial-block-list', 'version: 0\nroots:\n - ' + json.dumps(mapping) + '\n - ' + unused + '\n - ' + json.dumps(after), root / 'virtual.obj', True))
            variants.append(('partial-missing-earlier-version', truncated.replace('version: 0\n', '') + '\nversion: 0', root / 'virtual.obj', False))
            variants.append(('partial-ignores-later-setting', 'case-sensitive: true\n' + truncated + '\ncase-sensitive: false', root / 'VIRTUAL.OBJ', False))
            variants.append(('partial-preserves-earlier-setting', 'case-sensitive: false\n' + truncated, root / 'VIRTUAL.OBJ', True))
            variants.append(('partial-empty-first-root', 'version: 0\nroots: [' + unused + ', ' + json.dumps(mapping) + ']', root / 'virtual.obj', False))
            variants.append(('partial-retains-scalar-root-error', 'version: 0\nroots: [' + json.dumps(mapping) + ', scalar, ' + unused + ']', root / 'virtual.obj', False))
            variants.append(('partial-retains-alias-root-error', 'version: 0\nroots: [&saved ' + json.dumps(mapping) + ', *saved, ' + unused + ']', root / 'virtual.obj', False))
            archive = root / (arch + '.lib')
            assert run(['llvm-ar', 'rcs', archive, obj])['rc'] == 0
            node = dict(type='file', name='entry.lib', **{'external-contents': str(archive)})
            for _ in range(160):
                node = dict(type='directory', name='l', contents=[node])
            variants.append(('library-depth-160', json.dumps(dict(version=0, roots=[node])), root.joinpath(*(['l'] * 160), 'entry.lib'), True))
            # One reused candidate output observes all successive overlay edits,
            # including valid -> invalid -> restored variants.
            for label, text, query, succeeds in variants + [variants[0]]:
                overlay = root / 'map.yaml'
                overlay.write_text(text + '\n')
                options = ['/machine:' + arch, '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib', '/timestamp:0', '/vfsoverlay:' + str(overlay), str(query)]
                case = {'arch': arch, 'label': label, 'yaml': text, 'success': succeeds}
                for who, linker in [('reference', lld), ('retained', candidate), ('fresh', candidate)]:
                    output = root / (who + '.exe')
                    if who != 'retained':
                        output.unlink(missing_ok=True)
                    previous = output.read_bytes() if output.exists() else None
                    result = run([linker, *options, '/out:' + str(output)])
                    expected_success = succeeds
                    assert (result['rc'] == 0) == expected_success, (case, who, result)
                    if expected_success:
                        result['entry'] = entry_code(output, len(bytes.fromhex(expected)))
                        assert result['entry'] == expected, (case, who, result)
                    else:
                        assert (output.read_bytes() if output.exists() else None) == previous, (case, who, 'failed link changed output')
                    case[who] = result
                if succeeds:
                    # PE output differs only by output-independent image content.
                    assert (root / 'fresh.exe').read_bytes() == (root / 'retained.exe').read_bytes(), case
                report['cases'].append(case)
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(report["cases"])} VFS full CLI/reference/retained triples pass')


if __name__ == '__main__':
    main()
