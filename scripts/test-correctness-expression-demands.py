#!/usr/bin/env python3
"""F366: lazy PROVIDE RHS, frontend guards, and positional GNU archive demand."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BINARY = Path(sys.argv[1]).resolve()
SYSROOT = Path(subprocess.check_output(['rustc','--print','sysroot'],text=True).strip())
LLD = SYSROOT/'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
ENV = dict(os.environ,BALD_CACHE='off',DEBUGINFOD_URLS='')

with tempfile.TemporaryDirectory(prefix='bald-expression-demand-') as tmp:
    root = Path(tmp)
    for name in ['ld','ld.lld']:
        (root/name).symlink_to(BINARY)
    serial = 0

    def run(args, ok=True):
        r = subprocess.run(list(map(str,args)),cwd=root,env=ENV,capture_output=True,timeout=90)
        if ok: assert r.returncode == 0, (args,r.stderr.decode(errors='replace'))
        else: assert r.returncode != 0, (args,r.stdout,r.stderr)
        return r

    def assemble(name,source):
        path = root/(name+'.s')
        path.write_text(source+'\n.section .note.GNU-stack,"",@progbits\n')
        run(['clang','-c',path,'-o',root/(name+'.o')])
        return name+'.o'

    def archive(name,*objects):
        run(['llvm-ar','rcs',name+'.a',*objects])
        return name+'.a'

    def link(driver,args,ok=True):
        global serial
        serial += 1
        output = root/f'out-{serial}'
        command = ([LLD,'-flavor','gnu'] if driver == 'reference-lld' else ['ld'] if driver == 'reference-gnu' else [root/driver,'--no-fork'])
        r = run([*command,*args,'-o',output],ok)
        if not ok: return r
        symbols = {}
        for line in run(['nm','--defined-only',output]).stdout.decode().splitlines():
            fields = line.split()
            if len(fields) == 3: symbols[fields[2]] = int(fields[0],16)
        return symbols

    entry = assemble('entry','.text\n.globl _start\n_start: ret\n')
    member = assemble('member','.data\n.globl bar,baz\nbar: .quad 7\nbaz: .quad 9\n')
    library = archive('provider',member)
    use = assemble('use','.data\n.quad foo\n')
    for driver in ['ld','ld.lld','reference-gnu','reference-lld']:
        (root/'script').write_text('PROVIDE(foo = bar); x = DEFINED(baz) ? 1 : 2;')
        symbols = link(driver,['-T','script',entry,library])
        assert symbols['x'] == 2 and 'bar' not in symbols and 'baz' not in symbols, (driver,symbols)
        symbols = link(driver,[entry,use,'-T','script',library])
        assert symbols['foo'] == symbols['bar'] and 'baz' in symbols, (driver,symbols)
        link(driver,['-T','script',entry,use,library],driver.endswith('lld'))
        (root/'script').write_text('foo = DEFINED(bar) ? bar : 0;')
        symbols = link(driver,['-T','script',entry,library])
        if driver.endswith('lld'):
            assert symbols['foo'] == symbols['bar'], (driver,symbols)
        else:
            assert symbols['foo'] == 0 and 'bar' not in symbols, (driver,symbols)
        (root/'script').write_text('foo = bar;')
        symbols = link(driver,['-T','script',entry,library])
        assert symbols['foo'] == symbols['bar'], (driver,symbols)
        after = [entry,library,'-T','script']
        symbols = link(driver,after,driver.endswith('lld'))
        if driver.endswith('lld'): assert symbols['foo'] == symbols['bar'], (driver,symbols)
        symbols = link(driver,['--defsym=foo=bar',entry,library])
        assert symbols['foo'] == symbols['bar'], (driver,symbols)
        symbols = link(driver,[entry,library,'--defsym=foo=bar'],driver.endswith('lld'))
        if driver.endswith('lld'): assert symbols['foo'] == symbols['bar'], (driver,symbols)
        # GNU's position rule preserves explicit group rescans, including a
        # script or defsym after the final archive's expanded member.
        (root/'script').write_text('foo = bar;')
        for expression in [['-T','script'],['--defsym=foo=bar'],['--defsym','foo=bar']]:
            symbols = link(driver,[entry,'--start-group',library,*expression,'--end-group'])
            assert symbols['foo'] == symbols['bar'], (driver,expression,symbols)
            link(driver,[entry,'--start-group',library,'--end-group',*expression],driver.endswith('lld'))
    print('F366: unused/used PROVIDE, DEFINED guards, and script/defsym positions match GNU and LLD')

    # Referencing a provided name only in a dormant archive member is not
    # enough; extracting that member later activates its RHS transitively.
    dormant = assemble('dormant','.data\n.globl pull\npull: .quad foo\n')
    dormant_lib = archive('dormant',dormant)
    for driver in ['ld','ld.lld','reference-gnu','reference-lld']:
        (root/'script').write_text('PROVIDE(foo = bar);')
        symbols = link(driver,['-T','script',entry,dormant_lib,library])
        assert 'bar' not in symbols and 'pull' not in symbols, (driver,symbols)
        symbols = link(driver,['-u','pull',entry,dormant_lib,'-T','script',library])
        assert symbols['foo'] == symbols['bar'] and 'pull' in symbols, (driver,symbols)
        (root/'script').write_text('PROVIDE(foo = next); PROVIDE(next = bar);')
        symbols = link(driver,[entry,use,'-T','script',library])
        assert symbols['foo'] == symbols['next'] == symbols['bar'], (driver,symbols)
    print('F366: dormant/selected archive references and chained PROVIDEs activate only live RHS reads')

    # A retained archive closure must bind the expression-demand plan even
    # when the expanded object/member list and command line are unchanged.
    for driver in ['ld','ld.lld']:
        output = root/(driver+'.warm')
        cache_env = dict(ENV,BALD_CACHE=str(output)+'.cache')
        command = [root/driver,'--no-fork','-T','script',entry,library,'-o',output,'--stats']
        (root/'script').write_text('PROVIDE(foo = bar); x = DEFINED(baz) ? 1 : 2;')
        r = subprocess.run(list(map(str,command)),cwd=root,env=cache_env,capture_output=True,timeout=90)
        assert r.returncode == 0, r.stderr
        (root/'script').write_text('x = bar;')
        r = subprocess.run(list(map(str,command)),cwd=root,env=cache_env,capture_output=True,timeout=90)
        assert r.returncode == 0, r.stderr
        warm = output.read_bytes()
        cold = root/(driver+'.cold')
        command = [root/driver,'--no-fork','-T','script',entry,library,'-o',cold]
        r = subprocess.run(list(map(str,command)),cwd=root,env=ENV,capture_output=True,timeout=90)
        assert r.returncode == 0, r.stderr
        assert warm == cold.read_bytes(), (driver,r.stderr)
    print('F366: retained archive closures reselect after expression-demand edits and match cold links')
