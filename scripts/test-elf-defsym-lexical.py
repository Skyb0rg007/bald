#!/usr/bin/env python3
"""Full-link F272-R1/R2 regression matrix; pass a complete Bald executable."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_lld import reference_lld


def run(args):
    return subprocess.run(list(map(str, args)), capture_output=True, timeout=180)


def success(args):
    p = run(args)
    assert p.returncode == 0, (list(map(str, args)), p.stderr.decode(errors='replace'))
    return p


def main():
    binary = Path(sys.argv[1]).resolve()
    cases = []
    with tempfile.TemporaryDirectory(prefix='bald-defsym-lexical-') as tmp:
        w = Path(tmp)
        for name in ['foo', 'foo+', 'foo/', 'a b', 'a;b', 'a=b']:
            src = w / ('entry' + str(len(list(w.glob('*.s')))) + '.s')
            src.write_text('.globl _start\n_start: mov $' + json.dumps(name) + ',%edi\nmov $60,%eax\nsyscall\n')
            success(['clang', '-c', src, '-o', str(src) + '.o'])
        objects = dict(zip(['foo', 'foo+', 'foo/', 'a b', 'a;b', 'a=b'], sorted(w.glob('entry*.s.o'))))
        for program in ['ld', 'ld.lld']:
            candidate = w / program
            candidate.symlink_to(binary)
            reference = reference_lld('ld.lld') if program == 'ld.lld' else 'ld'
            assignments = [(text, 'foo', 42) for text in [
                'foo /* comment */ =42', 'foo# comment\n=42', 'foo\n/* comment */=42',
                'foo=42', ' foo = 42 ']]
            assignments += [('"' + name + '"=42', name, 42) for name in ['foo+', 'a b', 'a;b', 'a=b']]
            if program == 'ld':
                assignments.extend([(text, 'foo', 42) for text in ['fooé=42', 'éfoo=42', 'foo@=42']])
                assignments.append(('foo/=42', 'foo/', 42))
                assignments.append(('foo/ /*comment*/=42', 'foo/', 42))
            if program == 'ld.lld':
                assignments.append(('foo/*comment*/=42', 'foo', 42))
            for joined in [False, True]:
                for text, name, expected in assignments:
                    opts = ['--defsym=' + text] if joined else ['--defsym', text]
                    for tool in [reference, candidate]:
                        out = w / 'out'
                        success([tool, *opts, objects[name], '-o', out])
                        assert run([out]).returncode == expected
                        symbols = success(['nm', out]).stdout.decode()
                        assert any(line.endswith(' A ' + name) for line in symbols.splitlines()), symbols
                    for value in [42, 43, 42]:
                        edit_text = text.rsplit('=', 1)[0] + '=' + str(value)
                        edit_opts = ['--defsym=' + edit_text] if joined else ['--defsym', edit_text]
                        success([candidate, '--incremental', *edit_opts, objects[name], '-o', w / 'lexical-cached'])
                        for old in w.glob('lexical-fresh*'):
                            old.unlink()
                        success([candidate, '--incremental', *edit_opts, objects[name], '-o', w / 'lexical-fresh'])
                        assert (w / 'lexical-cached').read_bytes() == (w / 'lexical-fresh').read_bytes()
                        assert run([w / 'lexical-cached']).returncode == value
                    cases.append((program, joined, text, expected))
                for text in ['foo bar=42', 'foo;bar=42', 'foo\tbar=42'] + (['fooébar=42', 'foo@bar=42', 'foo/*comment*/=42'] if program == 'ld' else []):
                    opts = ['--defsym=' + text] if joined else ['--defsym', text]
                    for tool in [reference, candidate]:
                        out = w / 'failed'
                        out.write_bytes(b'previous output')
                        assert run([tool, *opts, objects['foo'], '-o', out]).returncode != 0
                        if tool == candidate:
                            assert out.read_bytes() == b'previous output'
                    success([candidate, '--incremental', '--defsym=foo=42', objects['foo'], '-o', w / 'warm-failure'])
                    previous = (w / 'warm-failure').read_bytes()
                    assert run([candidate, '--incremental', *opts, objects['foo'], '-o', w / 'warm-failure']).returncode != 0
                    assert (w / 'warm-failure').read_bytes() == previous
                    cases.append((program, joined, text, 'rejected'))
            for op, expected in [('+', 13), ('-', 7), ('*', 30), (' /', 3), ('&', 2), ('|', 11), ('<<', 80), ('>>', 1), ('^', 9)]:
                for joined in [False, True]:
                    opts = ['--defsym=foo=10', '--defsym=foo' + op + '=3'] if joined else ['--defsym', 'foo=10', '--defsym', 'foo' + op + '=3']
                    for tool in [reference, candidate]:
                        out = w / 'compound'
                        p = run([tool, *opts, objects['foo'], '-o', out])
                        assert (p.returncode == 0) == (program == 'ld'), (program, op, p.stderr)
                        if program == 'ld':
                            assert run([out]).returncode == expected
                    if program == 'ld':
                        # Ordered prior alias/expression definitions must remain available.
                        for initial in [['--defsym=foo=other', '--defsym=other=10'], ['--defsym=foo=(5+5)']]:
                            success([candidate, *initial, '--defsym=foo' + op + '=3', objects['foo'], '-o', w / 'mixed'])
                            assert run([w / 'mixed']).returncode == expected
                        # Same output and state paths exercise retained option edits.
                        for operand in [3, 2, 3]:
                            edit = ['--defsym=foo=10', '--defsym=foo' + op + '=' + str(operand)]
                            success([candidate, '--incremental', *edit, objects['foo'], '-o', w / 'cached'])
                            for old in w.glob('fresh*'):
                                old.unlink()
                            success([candidate, '--incremental', *edit, objects['foo'], '-o', w / 'fresh'])
                            assert (w / 'cached').read_bytes() == (w / 'fresh').read_bytes()
                    cases.append((program, joined, op, expected if program == 'ld' else 'rejected'))
            if program == 'ld':
                for tool in [reference, candidate]:
                    p = success([tool, '--defsym=fooé=42', objects['foo'], '-o', w / 'warn'])
                    assert p.stderr
                    assert run([tool, '--fatal-warnings', '--defsym=fooé=42', objects['foo'], '-o', w / 'fatal']).returncode != 0
                (w / 'member.s').write_text('.globl foo\nfoo: jmp missing_archive_dependency\n')
                success(['clang', '-c', w / 'member.s', '-o', w / 'member.o'])
                success(['ar', 'rcs', w / 'libfoo.a', w / 'member.o'])
                for tool in [reference, candidate]:
                    success([tool, '--defsym=foo=10', '--defsym=foo+=3', objects['foo'], w / 'libfoo.a', '-o', w / 'archive'])
                    assert run([w / 'archive']).returncode == 13
                for tool in [reference, candidate]:
                    assert run([tool, '--defsym=foo+=3', objects['foo'], '-o', w / 'undefined']).returncode != 0
        print(json.dumps(dict(binary=str(binary), cases=len(cases), passed=cases), indent=2))


if __name__ == '__main__':
    main()
