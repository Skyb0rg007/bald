#!/usr/bin/env python3
"""End-to-end ELF regressions; pass a freshly built bald executable."""
import ctypes
import pathlib
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()
def run(*args):
    return subprocess.check_output([str(a) for a in args], stderr=subprocess.STDOUT, text=True)
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    lld = root / 'ld.lld'
    lld.symlink_to(binary)
    gnu = root / 'ld'
    gnu.symlink_to(binary)
    def obj(name, source):
        path = root / (name + '.s')
        path.write_text(source)
        output = path.with_suffix('.o')
        run('cc', '-c', path, '-o', output)
        return output
    def script(name, source):
        path = root / name
        path.write_text(source)
        return path
    def link(driver, name, *args):
        path = root / name
        run(driver, '-o', path, *args)
        return path
    def dyn(path):
        return run('readelf', '--dyn-syms', '-W', path)
    plain = obj('plain', '.text\n.globl foo\n.type foo,@function\nfoo: mov $7,%eax; ret\n.globl bar\nbar: ret\n')
    ref = obj('ref', '.text\n.globl _start\n_start: call "foo@@NOPE"; mov %eax,%edi; mov $60,%eax; syscall\n')
    exe = link(lld, 'ref-exe', ref, plain)
    assert subprocess.run([exe]).returncode == 7
    version = script('version', 'V { global: foo; bar; };')
    for index, flags in enumerate([[], ['--version-script='+str(version)]]):
        provider_so = link(gnu, f'foo-provider{index}.so', '-shared', plain, *flags)
        exe = link(lld, f'dso-reference{index}', ref, provider_so, '--dynamic-linker=/lib64/ld-linux-x86-64.so.2')
        assert subprocess.run([exe]).returncode == 7
    exports = obj('exports', '.section .exports,""\n.asciz "fo*"\n')
    so = link(gnu, 'exports.so', '-shared', '--version-exports-section=V', plain, exports)
    assert 'foo@@V' in dyn(so) and ' bar' not in dyn(so)
    so = link(gnu, 'empty.so', '-shared', '--version-exports-section=V', plain)
    assert ' foo' not in dyn(so) and ' bar' not in dyn(so)
    anonymous = script('anonymous', '{ global: foo; };')
    so = link(lld, 'anonymous.so', '-shared', '--version-script='+str(version), '--version-script='+str(anonymous), plain)
    assert 'foo@@' not in dyn(so) and ' foo' in dyn(so)
    for suffix in ['~', '@', "'", '`', '/', '%', '+', '=']:
        invalid = script('invalid', 'V { global: foo'+suffix+'; local: bar'+suffix+'; };')
        so = link(gnu, 'invalid.so', '-shared', '--version-script='+str(invalid), plain)
        assert 'foo@@V' in dyn(so) and ' bar' not in dyn(so)
    for pattern in ['f[[.o.]]o', 'f[[=o=]]o']:
        so = link(gnu, 'pattern.so', '-shared', '-Bsymbolic', '--export-dynamic-symbol='+pattern, plain)
        assert ' foo' in dyn(so)
    version = script('weak-version', 'V { global: foo; };')
    explicit = obj('explicit', '.text\n.weak a\n.type a,@function\na: mov $1,%eax; ret\n.symver a,foo@V\n')
    default = obj('default', '.text\n.weak b\n.type b,@function\nb: mov $2,%eax; ret\n.symver b,foo@@V\n')
    for index, objects in enumerate([(explicit, default), (default, explicit)]):
        so = link(lld, f'weak{index}.so', '-shared', '--version-script='+str(version), *objects)
        assert ctypes.CDLL(str(so)).foo() == 2
    # Last exact remaps override earlier exact and wildcard rules.
    for first in ['x.o', 'x.*']:
        so = link(lld, 'remap.so', '-shared', f'--remap-inputs={first}={plain}', f'--remap-inputs=x.o={default}', '--version-script='+str(version), 'x.o')
        assert 'foo@@V' in dyn(so)
    ordered = link(lld, 'ordered.so', '-shared', '--hash-style=sysv', plain)
    names = [line.split()[-1] for line in dyn(ordered).splitlines() if 'GLOBAL' in line and ' UND ' not in line]
    assert names.index('foo') < names.index('bar'), names
    provider = obj('provider', '.text\n.globl xa\n.type xa,@function\nxa: ret\n')
    pv = script('provider-version', 'V { global: xa; };')
    dependency = link(gnu, 'provider.so', '-shared', '--soname=provider.so', '--version-script='+str(pv), provider)
    consumer = obj('consumer', '.text\n.globl consumer\nconsumer: jmp xa@PLT\n')
    consumer_so = link(gnu, 'consumer.so', '-shared', consumer, dependency)
    member = obj('member', '.text\n.globl implementation,extracted_marker\nimplementation: ret\nextracted_marker: ret\n.symver implementation,xa@@V\n')
    archive = root / 'archive.a'
    run('ar', 'rcs', archive, member)
    start = obj('start', '.text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n')
    exe = link(lld, 'archive-exe', start, '--no-as-needed', consumer_so, archive)
    assert 'extracted_marker' not in run('readelf', '-sW', exe)
    print('ELF backlog regressions passed')
