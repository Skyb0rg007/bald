#!/usr/bin/env python3
"""GNU/LLD DSO demand regression matrix. Usage: test-dso-demand.py BALD.

DSO_DEMAND_CASE selects one issue; DSO_TEST_THREADS selects the worker count.
"""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

bald = str(Path(sys.argv[1]).resolve())
selected = os.environ.get('DSO_DEMAND_CASE', 'all')
assert selected in ('all', 'F2225', 'F2228', 'F2230', 'F2233', 'F2234')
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
    def link(*args, lld=False):
        cmd('cc', '-Bdriver', *(['-fuse-ld=lld', '-Wl,--why-extract=extract.txt'] if lld else []), '-Wl,--no-fork,--threads='+os.environ.get('DSO_TEST_THREADS','1'), *args, '-o', 'out')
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
    if selected in ('all', 'F2225'):
        for archive in [('libweak.a','libdef.a'), ('both.a',)]:
            cmd('ar', 'crs', 'both.a', 'weak.o', 'def.o')
            link('main.o', *archive, './strong.so', lld=True)
            value('3 4 4')
            link('-shared', 'main.o', *archive, './strong.so', lld=True)
            assert any(line.endswith(' D x') for line in cmd('nm', '-D', 'out').splitlines())
        link('-shared', 'main.o', 'libweak.a', './strong.so', 'libdef.a', lld=True)
        assert not any(line.endswith(' D x') for line in cmd('nm', '-D', 'out').splitlines())
    if selected in ('all', 'F2234'):
        dso('weakdso', 'extern int x __attribute__((weak)); int get(void){return &x?x:-1;}')
        obj('real', '#include <stdio.h>\nextern int __real_x __attribute__((weak)); int __wrap_x=7; int get(void); int main(){printf("%d %d\\n", &__real_x?__real_x:-1,get());}')
        for order in [('libdef.a','./weakdso.so'),('./weakdso.so','libdef.a')]:
            link('real.o', *order, '-Wl,--wrap=x', lld=True)
            value('-1 -1')
            link('-shared', 'real.o', *order, '-Wl,--wrap=x', lld=True)
            assert not any(line.endswith(' D x') for line in cmd('nm', '-D', 'out').splitlines())
            link('real.o', *order, '-Wl,--wrap=x,--wrap=u1,--wrap=u2,--wrap=u3', lld=True)
            value('-1 -1')
        for order in [('libdef.a','./strong.so'),('./strong.so','libdef.a')]:
            link('real.o', *order, '-Wl,--wrap=x', lld=True)
            value('4 4')
    if selected in ('all', 'F2230'):
        obj('empty', 'int main(void){return 0;}')
        dso('wrapped', 'int x(void); int __wrap_x(void){return x();}')
        link('empty.o', '-Wl,--as-needed,--wrap=x', './wrapped.so')
        assert needed('wrapped.so')
    if selected in ('all', 'F2228'):
        obj('regular', 'int x=3; int y=2;')
        obj('read', 'extern int x; int main(void){return x!=2;}')
        Path('assign.ld').write_text('x = y;')
        dso('provider', 'int x=8;')
        link('regular.o', 'read.o', '-Wl,--as-needed', './provider.so', 'assign.ld')
        assert not needed('provider.so')
        value('')
    if selected in ('all', 'F2233'):
        dso('dependency', 'int x=2;')
        dso('consumer', 'extern int x; int get(void){return x;}', './dependency.so')
        obj('call', '#include <stdio.h>\nint get(void); int main(){printf("%d\\n",get());}')
        link('call.o', 'libdef.a', './consumer.so', '-Wl,-rpath-link,.')
        value('2')
        Path('version.ld').write_text('V { global: x; };')
        dso('versiondep', 'int x=2;', '-Wl,--version-script=version.ld')
        dso('versionuser', 'extern int x; int get(void){return x;}', './versiondep.so')
        obj('versiondef', 'int impl=4; __asm__(".symver impl,x@@V");')
        cmd('ar', 'crs', 'version.a', 'versiondef.o')
        link('call.o', 'version.a', './versionuser.so', '-Wl,-rpath-link,.')
        value('2')
        dso('middle', 'extern int x; int mid(void){return x;}', './dependency.so')
        dso('transitive', 'extern int x; int get(void){return x;}', '-Wl,--no-as-needed', './middle.so')
        link('call.o', 'libdef.a', './transitive.so', '-Wl,-rpath-link,.')
        value('2')
        dso('cyclea', 'int get(void){return 2;}')
        dso('cycleb', 'int mid(void){return 1;}', '-Wl,--no-as-needed', './cyclea.so')
        dso('cyclea', 'extern int x; int get(void){return x;}',
            '-Wl,--no-as-needed', './dependency.so', './cycleb.so')
        link('call.o', 'libdef.a', './cyclea.so', '-Wl,-rpath-link,.')
        value('2')
        obj('readcall', '#include <stdio.h>\nextern int x; int get(void); int main(){printf("%d %d\\n",x,get());}')
        dso('weakprovider', '__attribute__((weak)) int x=5;')
        for provider, expected in [('dependency', '2 2'), ('weakprovider', '5 5')]:
            for group in [False, True]:
                args = ['libdef.a','readcall.o','-Wl,--as-needed',f'./{provider}.so','-Wl,--no-as-needed','./strong.so']
                if group:
                    args = ['-Wl,--start-group',*args,'-Wl,--end-group']
                link(*args)
                value(expected)
print(f'DSO demand regression matrix passed ({selected})')
