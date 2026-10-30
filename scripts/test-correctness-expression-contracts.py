#!/usr/bin/env python3
"""F294/F224-R4/R5/R6/R9: native reference links and retained script edits."""
import argparse
import hashlib
import json
import os
import shlex
from pathlib import Path
import subprocess
import tempfile
from correctness_elf_support import Elf
from reference_lld import reference_lld


def run(command, cache='0'):
    return subprocess.run(list(map(str, command)), capture_output=True, timeout=30,
                          env=dict(os.environ, BALD_CACHE=cache))


def observe(path):
    elf = Elf(path)
    symbols = elf.symbols()
    chosen = symbols['chosen']
    section = 'ABS' if chosen[4] == 0xfff1 else next(
        name for name, header in elf.sections.items() if header == elf.headers[chosen[4]])
    payload = elf.sections.get('.probe')
    return {'value': chosen[0], 'section': section,
            'bytes': elf.section_bytes(payload).hex() if payload else '',
            'exit': run([path]).returncode}


def cases():
    for expression in ['NEXT(anchor)', 'NEXT(.)', 'NEXT(ADDR(.text))',
                       'NEXT(ABSOLUTE(anchor))', 'NEXT(3)', 'NEXT(16)', 'ALIGN(anchor)']:
        for inside in [False, True]:
            yield 'next', expression, 'gnu', inside, False
    for expression in ['ASSERT(7,"ok")', 'ASSERT(anchor,"ok")', 'ASSERT(.,"ok")',
                       'ASSERT(7,"ok") + 3', 'ABSOLUTE(ASSERT(7,"ok"))',
                       'ASSERT(0,"bad")', 'ASSERT(7,"ok") ? 11 : 22']:
        for dialect in ['gnu', 'lld']:
            for inside in [False, True]:
                yield 'assert', expression, dialect, inside, False
    for expression in ['NEXT(16)', 'BLOCK(16)', 'ABSOLUTE(NEXT(16))',
                       'org(R)', 'len(R)', 'ORIGIN(R)', 'LENGTH(R)', 'ALIGN(16)']:
        for dialect in ['gnu', 'lld']:
            yield 'grammar', expression, dialect, False, False
    for expression in ['DATA_SEGMENT_END(.)', 'DATA_SEGMENT_END((.))',
                       'DATA_SEGMENT_END(+.)', 'DATA_SEGMENT_END(ABSOLUTE(.))',
                       'DATA_SEGMENT_END(. + 0)', 'DATA_SEGMENT_END( /*comment*/ . )',
                       'DATA_SEGMENT_END(7)', 'DATA_SEGMENT_END(anchor)',
                       'DATA_SEGMENT_END(ABSOLUTE(7))']:
        for dialect in ['gnu', 'lld']:
            for inside in [False, True]:
                yield 'end-syntax', expression, dialect, inside, False
    for expression in ['08', '09', '019', '0789', '0081', '019K', '078M',
                       '0199', '018K', '+019', '-019', '000', '09K', '019 * 2',
                       'ffh', 'FFH', 'abh', 'abcdh', 'Ah', 'fH', 'ffx', 'FFX',
                       'ffh_extra', 'ffhello', '0', '010', '0x17', '2K']:
        for dialect in ['gnu', 'lld']:
            for defsym in [False, True]:
                yield 'numeric', expression, dialect, False, defsym


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bald', type=Path)
    parser.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    bald = args.bald.resolve()
    records = []
    with tempfile.TemporaryDirectory(prefix='bald-expression-contracts-') as directory:
        root = Path(directory)
        (root / 'entry.s').write_text('.globl ffh,FFH\n.set ffh,13\n.set FFH,14\n.globl _start\n_start: mov $60,%eax; mov $exit_value,%edi; syscall\n')
        assembled = run(['clang', '-c', root / 'entry.s', '-o', root / 'entry.o'])
        assert assembled.returncode == 0, assembled.stderr
        for number, (family, expr, dialect, inside, defsym) in enumerate(cases()):
            reference = reference_lld('ld.lld') if dialect == 'lld' else 'ld'
            candidate = [bald] + (['-flavor', 'ld.lld'] if dialect == 'lld' else [])
            script = root / 'layout.ld'
            retained, fresh, refout = [root / name for name in ['retained', 'fresh', 'reference']]
            retained.unlink(missing_ok=True)
            script.write_text('SECTIONS { . = 0x400004; .text : { *(.text) } chosen = 7; exit_value = chosen; }')
            initialized = run([*candidate, '-T', script, root / 'entry.o', '-o', retained],
                              cache=str(root / f'cache-{number}'))
            assert initialized.returncode == 0, initialized.stderr
            sequence = []
            # Same script, output and response paths across an edit, repeat and restore.
            for step, vma in enumerate([0x400004, 0x402004, 0x402004, 0x400004]):
                assignment = '' if defsym else f'chosen = {expr};'
                body = 'MEMORY { R : ORIGIN = 0x400000, LENGTH = 0x1000000 } ' if family == 'grammar' else ''
                body += f'ffh_extra = 13; ffhello = 17; SECTIONS {{ . = {vma}; .text : {{ anchor = .; *(.text) '
                body += assignment if inside else ''
                body += ' } > R ' if family == 'grammar' else ' } '
                body += assignment if not inside else ''
                body += ' .probe ALIGN(0x1000) : { QUAD(chosen) }'
                body += ' > R' if family == 'grammar' else ''
                body += ' exit_value = chosen & 255; }'
                script.write_text(body)
                extra = [f'--defsym=chosen={expr}'] if defsym else []
                common = ['-T', script, root / 'entry.o', *extra]
                refout.write_bytes(b'reference prior output')
                ref = run([reference, *common, '-o', refout])
                accepted = not (family == 'assert' and (expr == 'ASSERT(0,"bad")' or dialect == 'gnu' and expr == 'ASSERT(anchor,"ok")')
                                or family == 'grammar' and (expr in ['org(R)', 'len(R)']
                                    or dialect == 'lld' and ('NEXT' in expr or 'BLOCK' in expr))
                                or family == 'numeric' and dialect == 'lld' and expr in ['ffx', 'FFX']
                                or family == 'end-syntax' and dialect == 'lld'
                                    and expr not in ['DATA_SEGMENT_END(.)', 'DATA_SEGMENT_END( /*comment*/ . )'])
                assert (ref.returncode == 0) == accepted, (family, expr, dialect, ref.stderr)
                before = retained.read_bytes() if retained.exists() else None
                rsp = root / 'link.rsp'
                rsp.write_text(shlex.join(map(str, [*common, '-o', retained])))
                linked = run([*candidate, '@' + str(rsp)], cache=str(root / f'cache-{number}'))
                fresh.unlink(missing_ok=True)
                cold = run([*candidate, *common, '-o', fresh])
                assert (ref.returncode == 0) == (linked.returncode == 0) == (cold.returncode == 0), (family, expr, dialect, ref.stderr, linked.stderr)
                if ref.returncode:
                    assert not fresh.exists()
                    if dialect == 'gnu' and not refout.exists():
                        assert not retained.exists(), (family, expr, dialect, 'failed cleanup differs')
                    else:
                        assert refout.read_bytes() == b'reference prior output'
                        assert (retained.read_bytes() if retained.exists() else None) == before, (family, expr, dialect, 'failure overwrote prior output')
                    observation = {'accepted': False}
                else:
                    observation = observe(retained)
                    assert observation == observe(fresh) == observe(refout), (family, expr, dialect, observation, observe(refout))
                    assert retained.read_bytes() == fresh.read_bytes(), (family, expr, 'retained/fresh')
                    assert observation['exit'] == observation['value'] % 256, observation
                sequence.append(observation)
            assert sequence[0] == sequence[-1], (family, expr, 'restore')
            records.append({'family': family, 'expression': expr, 'dialect': dialect,
                            'inside': inside, 'defsym': defsym, 'sequence': sequence})
    sources = ['crates/bald-args-values/src/lib.rs', 'crates/bald-script-number/src/lib.rs',
               'crates/bald-script-parse-expr/src/lib.rs', 'crates/bald-script-expr/src/eval.rs']
    evidence = {'candidate_sha256': hashlib.sha256(bald.read_bytes()).hexdigest(),
                'source_base': run(['git', 'rev-parse', 'HEAD']).stdout.decode().strip(),
                'production_source_sha256': {p: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in sources},
                'references': {str(tool): run([tool, '--version']).stdout.decode().splitlines()[0]
                               for tool in ['ld', reference_lld('ld.lld')]},
                'cases': len(records), 'reference_candidate_pairs': len(records) * 4,
                'retained_fresh_pairs': len(records) * 4, 'records': records}
    if args.evidence:
        args.evidence.parent.mkdir(parents=True, exist_ok=True)
        args.evidence.write_text(json.dumps(evidence, indent=2) + '\n')
    print(f"{len(records)} expression cases, {len(records)*4} reference and retained/fresh pairs pass")


if __name__ == '__main__':
    main()
