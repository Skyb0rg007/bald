#!/usr/bin/env python3
"""Matched release controls for PE input/layout and ELF archive extensions."""
from pathlib import Path
import runpy


def controls(root, run, cases):
    objects = []
    for i in range(64):
        source = root / f'policy{i}.s'
        source.write_text(f'.text\n.globl pe{i}\npe{i}: ret\n.data\n.quad {i}\n')
        run(['clang', '--target=x86_64-windows-gnu', '-c', source, '-o', source.with_suffix('.obj')])
        objects.append(source.with_suffix('.obj').name)
    cases['gnu-pe-small'] = ['-m', 'i386pep', '-e', 'pe0', objects[0]]
    cases['gnu-pe-many'] = ['-m', 'i386pep', '-e', 'pe0', *objects]
    run(['ar', 'rc', 'policy.lib', *objects])
    cases['gnu-pe-archive'] = ['-m', 'i386pep', '-e', 'pe0', '--whole-archive', 'policy.lib']
    cases['pe-many'] = ['/nodefaultlib', '/entry:pe0', '/subsystem:console', *objects]


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
