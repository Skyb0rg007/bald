#!/usr/bin/env python3
"""F259: restart cached script evaluation and compare full ELF geometry to fresh."""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
from reference_lld import reference_lld
binary = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix='bald-effect-replay-') as d:
    root = Path(d)
    (root/'entry.s').write_text('.text\n.globl _start\n_start: mov $60,%eax; mov $42,%edi; syscall\n.section .data.rel.ro,"aw"\n.quad _start\n.data\n.quad 7\n')
    subprocess.run(['as',root/'entry.s','-o',root/'entry.o'],check=True)
    (root/'ld.lld').symlink_to(binary)
    for lld in [False,True]:
        for page in [4096,8192,4096]:
            script = root/'script.ld'
            script.write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } '
                f'. = DATA_SEGMENT_ALIGN({page},4096); '
                '.data.rel.ro : { *(.data.rel.ro) } . = DATA_SEGMENT_RELRO_END(0,.); '
                '.data : { *(.data) } . = DATA_SEGMENT_END(.); ASSERT(SIZEOF(.data)==8,"data extent") }')
            out = root/'out'
            args = ['--no-fork','--stats','--incremental','-T',str(script),'-z','relro',str(root/'entry.o'),'-o',str(out)]
            saved = None
            for cache in [str(root/'cache'),str(root/'cache'),'0',str(root/'cache')]:
                p = subprocess.run([str(root/'ld.lld') if lld else binary,*args],env=dict(os.environ,BALD_CACHE=cache),capture_output=True,timeout=60)
                assert p.returncode==0,p.stderr
                actual = out.read_bytes()
                if saved is None: saved=actual
                assert actual==saved
                assert subprocess.run([out]).returncode==42
    # Force expression evaluation after serialized restarts rather than letting
    # a null link bypass it. Only data geometry changes; the script stays fixed.
    script.write_text(script.read_text().replace('==8','>=8'))
    source = (root/'entry.s').read_text()
    logs = b''
    for lld in [False,True]:
        for padding in [0,16,0]:
            (root/'entry.s').write_text(source+f'.space {padding}\n')
            subprocess.run(['as',root/'entry.s','-o',root/'entry.o'],check=True)
            output = None
            for cache in [str(root/'effects-cache'),'0']:
                p = subprocess.run([str(root/'ld.lld') if lld else binary,*args],
                    env=dict(os.environ,BALD_CACHE=cache),capture_output=True,timeout=60)
                assert p.returncode == 0,p.stderr
                logs += p.stderr
                if output is None: output = out.read_bytes()
                assert out.read_bytes() == output
                assert subprocess.run([out]).returncode == 42
    assert re.search(rb'incremental script-expressions: reused [1-9][0-9]* groups',logs), logs
    # Rejected expressions must produce fresh diagnostics after a serialized
    # restart, including after both state-producing operations have run.
    valid_script = script.read_text()
    diagnostic_checks = 0
    for lld in [False, True]:
        driver = str(root/'ld.lld') if lld else binary
        before = out.read_bytes()
        script.write_text(valid_script.replace('SIZEOF(.data)>=8', '0'))
        errors = []
        for cache in [str(root/'effects-cache'), '0']:
            p = subprocess.run([driver,*args],env=dict(os.environ,BALD_CACHE=cache),
                capture_output=True,timeout=60)
            assert p.returncode != 0, p.stderr
            assert b'data extent' in p.stderr, p.stderr
            errors.append([line for line in p.stderr.splitlines() if b'data extent' in line])
            assert out.read_bytes() == before, 'failed assertion changed prior image'
            diagnostic_checks += 1
        assert errors[0] == errors[1], errors
        script.write_text(valid_script)
        p = subprocess.run([driver,*args],env=dict(os.environ,BALD_CACHE=str(root/'effects-cache')),
            capture_output=True,timeout=60)
        assert p.returncode == 0, p.stderr
        assert subprocess.run([out]).returncode == 42
    print(f'36 restarted replay/fresh geometry and execution checks plus {diagnostic_checks} '
          'cached/fresh assertion diagnostics passed; script-expression reuse observed')
