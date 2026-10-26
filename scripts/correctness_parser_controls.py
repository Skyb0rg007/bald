"""Valid extra parser controls for the all-open correctness performance suite."""
import shutil
import importlib
from pathlib import Path


ALL_OPEN_NAMES = (
    'gnu-phdr-combined', 'lld-phdr-combined',
    'gnu-output-targets', 'lld-output-targets', 'gnu-version-ascii',
    'gnu-overlay-assignments',
    'gnu-sort-name', 'lld-sort-name', 'gnu-sort-align', 'lld-sort-align',
    'gnu-sort-nested', 'lld-sort-nested',
    'gnu-file-class', 'lld-file-class',
    'gnu-script-vocabulary', 'lld-script-vocabulary',
    'gnu-nocrossrefs-alias', 'lld-nocrossrefs-alias',
    'gnu-memory-dense128', 'lld-memory-dense128',
    'gnu-memory-alias-repeated128', 'lld-memory-alias-repeated128',
    'gnu-memory-alias-distinct128', 'lld-memory-alias-distinct128',
)


def all_open_controls(root, count, obj, assemble, selected):
    """Return name/mode/flags/inputs records; supplemental objects stay local."""
    directory = root / f'all-open-{count}'
    directory.mkdir()
    controls = []

    def add(name, mode, text, *, inputs=None, positional=False, sources=()):
        if name not in selected:
            return
        script = directory / f'{name}.ld'
        script.write_text(text)
        controls.append(dict(name=name, mode=mode,
                             flags=[script] if positional else ['-T', script],
                             inputs=[obj] if inputs is None else inputs,
                             files=[script, *sources]))

    layout = 'SECTIONS { .text 0x400000 : { *(.text) } }\n'
    phdr = ('MEMORY { rom (rx) : ORIGIN = 0x400000, LENGTH = 0x100000\n'
            ' flash : ORIGIN = 0x800000, LENGTH = 0x10000 }\n'
            'REGION_ALIAS("flash_alias", flash)\n'
            'PHDRS { text PT_LOAD AT(0x800000) FLAGS(5) FLAGS(5);\n'
            ' meta PT_NULL AT(ORIGIN(flash_alias)) FLAGS(LENGTH(flash) == 0x10000 ? 4 : 6); }\n'
            'SECTIONS { .text 0x400000 : { *(.text) } :text :meta }\n')
    for mode in ['gnu', 'lld']:
        add(f'{mode}-phdr-combined', mode, phdr)
        add(f'{mode}-output-targets', mode,
            'OUTPUT_FORMAT(elf64-x86-64)\nOUTPUT_ARCH(i386:x86-64)\n' + layout)
        for name, pattern in [
            ('name', 'SORT_BY_NAME(.text)'),
            ('align', 'SORT_BY_ALIGNMENT(.text)'),
            ('nested', 'SORT_BY_NAME(SORT_BY_ALIGNMENT(.text))'),
        ]:
            add(f'{mode}-sort-{name}', mode,
                f'SECTIONS {{ .text 0x400000 : {{ *({pattern}) }} }}\n')
        add(f'{mode}-file-class', mode,
            'SECTIONS { .text 0x400000 : { *.[o](.text) } }\n')

    if 'gnu-version-ascii' in selected:
        symbols = ''.join(f' f{i};\n' for i in range(count))
        add('gnu-version-ascii', 'gnu',
            'VERSION { BENCH_1 { global: _start;\n' + symbols + 'local: *; }; }\n',
            positional=True)

    if 'gnu-overlay-assignments' in selected:
        source, overlay_obj = directory / 'overlay.s', directory / 'overlay.o'
        source.write_text('.section .ov_one,"a",@progbits\n.quad 23\n'
                          '.section .ov_two,"a",@progbits\n.quad 47\n'
                          '.section .note.GNU-stack,"",@progbits\n')
        assemble(source, overlay_obj)
        assignments = ''.join(f'bench_assignment_{i} = {i};\n' for i in range(count))
        add('gnu-overlay-assignments', 'gnu',
            'SECTIONS { .text 0x400000 : { *(.text) }\n'
            ' OVERLAY 0x500000 : AT(0x800000) {\n'
            '  .one { *(.ov_one) }\n  .two { *(.ov_two) }\n }\n}\n' + assignments,
            inputs=[obj, overlay_obj], sources=[source])

    vocabulary = {f'{mode}-script-vocabulary' for mode in ['gnu', 'lld']}
    if selected & vocabulary:
        search = directory / 'recherche-é'
        search.mkdir()
        unicode_obj = search / 'entrée.o'
        shutil.copy2(obj, unicode_obj)
        script = (f'SEARCH_DIR("{search}")\nEXTERN(_start)\n'
                  f'SECTIONS {{ .text 0x400000 : {{ "{unicode_obj}"(.text) }}\n'
                  ' .rodata : { ASCIZ "parser-control" } }\n'
                  'ASSERT(DEFINED(_start), "entry present");\n')
        for mode in ['gnu', 'lld']:
            add(f'{mode}-script-vocabulary', mode, script, inputs=[unicode_obj])

    crossrefs = {f'{mode}-nocrossrefs-alias' for mode in ['gnu', 'lld']}
    if selected & crossrefs:
        source, refs_obj = directory / 'allowed-refs.s', directory / 'allowed-refs.o'
        source.write_text('.section .data.ref,"aw",@progbits\n.balign 8\n'
                          '.quad target\n.quad script_alias\n'
                          '.section .rodata.target,"a",@progbits\n.balign 8\n'
                          '.global target\ntarget: .quad 23\n'
                          '.section .note.GNU-stack,"",@progbits\n')
        assemble(source, refs_obj)
        script = ('NOCROSSREFS(.text .data)\nscript_alias = target;\n'
                  'SECTIONS { .text 0x400000 : { *(.text) }\n'
                  ' .data : { *(.data.ref) }\n .rodata : { *(.rodata.target) } }\n')
        for mode in ['gnu', 'lld']:
            add(f'{mode}-nocrossrefs-alias', mode, script,
                inputs=[obj, refs_obj], sources=[source])
    for shape in ['dense128', 'alias-repeated128', 'alias-distinct128']:
        names = {f'{mode}-memory-{shape}' for mode in ['gnu', 'lld']}
        if not selected & names:
            continue
        provider = importlib.import_module('prepare-memory-performance-shapes')
        assembly, text = provider.fixture(shape, count, success_exit=23)
        source, memory_obj = directory / f'{shape}.s', directory / f'{shape}.o'
        source.write_text(assembly)
        assemble(source, memory_obj)
        for mode in ['gnu', 'lld']:
            add(f'{mode}-memory-{shape}', mode, text, inputs=[memory_obj],
                sources=[source, Path(provider.__file__)])
    return controls
