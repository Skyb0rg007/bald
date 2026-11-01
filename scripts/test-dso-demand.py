#!/usr/bin/env python3
"""GNU/LLD DSO demand regression matrix. Usage: test-dso-demand.py BALD."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

bald = str(Path(sys.argv[1]).resolve())
def cmd(*args):
    try:
        return sp.check_output(args, stderr=sp.STDOUT, text=True)
    except sp.CalledProcessError as error:
        print(error.output, file=sys.stderr)
        raise
with tempfile.TemporaryDirectory() as directory:
    os.chdir(directory)
    Path('driver').mkdir()
    Path('driver/ld').symlink_to(bald)
    Path('driver/ld.lld').symlink_to(bald)
    def obj(name, source):
        Path(name+'.c').write_text(source)
        cmd('cc', '-fPIC', '-c', name+'.c', '-o', name+'.o')
    def dso(name, source, *args):
        obj(name, source)
        cmd('cc', '-shared', name+'.o', '-o', name+'.so', '-Wl,-soname,'+name+'.so', *args)
    def link(*args):
        lld = any('--flavor=ld.lld' in arg for arg in args)
        args = [arg.replace('--flavor=ld.lld,', '').replace(',--flavor=ld.lld', '') for arg in args]
        args = [arg for arg in args if arg != '-Wl']
        cmd('cc', '-Bdriver', *(['-fuse-ld=lld'] if lld else []), '-Wl,--no-fork,--threads='+os.environ.get('DSO_TEST_THREADS','1'), *args, '-o', 'out')
    def needed(name):
        return name in cmd('readelf', '-d', 'out')
    def value(expected):
        assert cmd('./out').strip() == expected
    os.environ['LD_LIBRARY_PATH'] = directory
    os.environ['BALD_CACHE'] = 'off'
    obj('def', 'int x=4;')
    cmd('ar', 'crs', 'libdef.a', 'def.o')
    dso('strong', 'extern int x; int get(void){return x;}')
    obj('weak', 'extern int x __attribute__((weak)); int anchor=3; int a(void){return &x?x:-1;}')
    cmd('ar', 'crs', 'libweak.a', 'weak.o')
    obj('main', '#include <stdio.h>\nextern int anchor; int a(void),get(void); int main(){printf("%d %d %d\\n",anchor,a(),get());}')
    for archive in [('libweak.a','libdef.a'), ('both.a',)]:
        cmd('ar', 'crs', 'both.a', 'weak.o', 'def.o')
        link('main.o', *archive, './strong.so', '-Wl,--flavor=ld.lld')
        value('3 4 4')
        link('-shared', 'main.o', *archive, './strong.so', '-Wl,--flavor=ld.lld')
        assert any(line.endswith(' D x') for line in cmd('nm', '-D', 'out').splitlines())
    link('-shared', 'main.o', 'libweak.a', './strong.so', 'libdef.a', '-Wl,--flavor=ld.lld')
    assert not any(line.endswith(' D x') for line in cmd('nm', '-D', 'out').splitlines())
    dso('weakdso', 'extern int x __attribute__((weak)); int get(void){return &x?x:-1;}')
    obj('real', '#include <stdio.h>\nextern int __real_x __attribute__((weak)); int __wrap_x=7; int get(void); int main(){printf("%d %d\\n", &__real_x?__real_x:-1,get());}')
    for order in [('libdef.a','./weakdso.so'),('./weakdso.so','libdef.a')]:
        link('real.o', *order, '-Wl,--flavor=ld.lld,--wrap=x')
        value('-1 -1')
        link('-shared', 'real.o', *order, '-Wl,--flavor=ld.lld,--wrap=x')
        assert not any(line.endswith(' D x') for line in cmd('nm', '-D', 'out').splitlines())
    obj('empty', 'int main(void){return 0;}')
    dso('wrapped', 'int x(void); int __wrap_x(void){return x();}')
    link('empty.o', '-Wl,--as-needed,--wrap=x', './wrapped.so')
    assert needed('wrapped.so')
    obj('regular', 'int x=3; int y=2;')
    obj('read', 'extern int x; int main(void){return x!=2;}')
    Path('assign.ld').write_text('x = y;')
    dso('provider', 'int x=8;')
    link('regular.o', '-Wl,--as-needed', './provider.so', 'read.o', 'assign.ld')
    assert not needed('provider.so')
    value('')
    dso('dependency', 'int x=2;')
    dso('consumer', 'extern int x; int get(void){return x;}', './dependency.so')
    obj('call', '#include <stdio.h>\nint get(void); int main(){printf("%d\\n",get());}')
    link('call.o', 'libdef.a', './consumer.so', '-Wl,-rpath-link,.')
    value('2')
    dso('middle', 'extern int x; int mid(void){return x;}', './dependency.so')
    dso('transitive', 'extern int x; int get(void){return x;}', '-Wl,--no-as-needed', './middle.so')
    link('call.o', 'libdef.a', './transitive.so', '-Wl,-rpath-link,.')
    value('2')
    obj('readcall', '#include <stdio.h>\nextern int x; int get(void); int main(){printf("%d %d\\n",x,get());}')
    for group in [False, True]:
        args = ['libdef.a','readcall.o','-Wl,--as-needed','./dependency.so','-Wl,--no-as-needed','./strong.so']
        if group:
            args = ['-Wl,--start-group',*args,'-Wl,--end-group']
        link(*args)
        value('2 2')
print('DSO demand regression matrix passed')
