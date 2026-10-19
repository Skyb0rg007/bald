#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Independent application contracts, in a disposable WASI filesystem."""
from pathlib import Path
import subprocess
import sys
import tempfile


def contracts(application):
    basic = '# Hello\n\n**bold** & café\n'
    html = '<h1>Hello</h1>\n<p><strong>bold</strong> &amp; café</p>\n'
    if application == 'pulldown-cmark':
        return [([], basic, 0, html, (), ()), ([], basic*4096, 0, html*4096, (), ()),
                (['-T', '-S', '-L'], '| a | b |\n|---|---|\n| 1 | 2 |\n\n~~gone~~\n\n- [x] done\n',
                 0, None, ('<table>', '<del>gone</del>', 'type="checkbox"'), ()),
                (['-R'], '[missing][absent]\n', 1, None, (), ('1 broken links',))]
    if application == 'ripgrep':
        return [(['-n', '-i', 'café|rust', '-'], 'café\nRUST\nother\n', 0,
                 '1:café\n2:RUST\n', (), ()),
                (['-o', r'\p{Greek}+', '-'], 'hello αβγ world\n', 0, 'αβγ\n', (), ()),
                (['absent', '-'], 'present\n', 1, '', (), ())]
    if application == 'zlib':
        return [([], '', 0, 'zlib=ok\n', (), ())]
    raise ValueError('unknown WASI application: '+application)


def main():
    node, module, application = sys.argv[1:]
    module = str(Path(module).resolve())
    with tempfile.TemporaryDirectory(prefix='wasm-wasi-contract-') as directory:
        for flags, stdin, code, stdout, contains, errors in contracts(application):
            result = subprocess.run([node, str(Path(__file__).with_name('wasi.cjs')), module, *flags],
                                    input=stdin, capture_output=True, text=True, cwd=directory, timeout=60)
            if (result.returncode != code or stdout is not None and result.stdout != stdout
                    or not all(text in result.stdout for text in contains)
                    or not all(text in result.stderr for text in errors)):
                raise RuntimeError(f'{application} {flags}: exit={result.returncode}; '
                                   f'stdout={result.stdout[:1000]!r}; stderr={result.stderr[:1000]!r}')
    print(application+'=ok')


if __name__ == '__main__':
    main()
