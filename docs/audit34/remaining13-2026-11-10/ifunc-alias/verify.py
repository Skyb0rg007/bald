import pathlib, subprocess, os, sys, json
p = pathlib.Path(__file__).parent
candidate = pathlib.Path(sys.argv[1]).resolve()
prefix = sys.argv[2]
links = p / (prefix + '-linkers')
links.mkdir(exist_ok=True)
for flavor in ['ld', 'ld.lld']:
    path = links / flavor
    if path.is_symlink(): path.unlink()
    path.symlink_to(candidate)
lld = '/workspace/.bald-tools/rustup/toolchains/1.99.0-x86_64-unknown-linux-gnu/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
env = {**os.environ, 'BALD_CACHE': '0'}
rows = []
def run(command):
    return subprocess.run(command, cwd=p, env=env, capture_output=True)
def syms(lib):
    out = subprocess.check_output(['llvm-readelf', '--dyn-symbols', str(p / lib)], text=True)
    return {line.split()[-1]: line.split()[3] for line in out.splitlines() if line.split()[-1:] in [['g'], ['ds']]}
for flavor, ref in [('ld', '/usr/bin/ld'), ('ld.lld', lld)]:
    for alias, aargs in [('defsym', ['--defsym', 'ds=g']), ('defchain', ['--defsym', 'ds0=g', '--defsym', 'ds=ds0']), ('script', ['-T', 'alias.ld']), ('scriptchain', ['-T', 'chain.ld'])]:
        for option, opts in [('plain', []), ('bsymbolic', ['-Bsymbolic']), ('dynlist', ['--dynamic-list=dl']), ('bsymfunc', ['-Bsymbolic-functions'])]:
            statuses = {}
            for implementation, linker in [('candidate', str(links / flavor)), ('reference', ref)]:
                tag = '-'.join([prefix, implementation, flavor, alias, option])
                lib, exe = 'lib' + tag + '.so', tag
                linked = run([linker, '-m', 'elf_i386', '-shared', '-soname', lib, '-o', lib, 'l.o', *aargs, *opts])
                if linked.returncode:
                    statuses[implementation] = {'link': linked.returncode, 'stderr': linked.stderr.decode()[:300]}
                    continue
                main = run([linker, '-m', 'elf_i386', '--dynamic-linker=' + os.environ['BALD_TEST_I386_LOADER'], '-o', exe, 'm.o', lib, '-rpath', str(p)])
                if main.returncode:
                    statuses[implementation] = {'main_link': main.returncode, 'stderr': main.stderr.decode()[:300]}
                    continue
                result = run([os.environ['BALD_TEST_I386_EMULATOR'], str(p / exe)])
                statuses[implementation] = {'exit': result.returncode, 'types': syms(lib)}
            rows.append({'kind': 'i386', 'flavor': flavor, 'alias': alias, 'option': option, **statuses})
# The known LLD direct-native-address policy must remain FUNC rather than
# being generalized to the alias-only resolver-export repair.
for obj in ['l.o', 'direct.o']:
    statuses = {}
    for implementation, linker in [('candidate', str(links / 'ld.lld')), ('reference', lld)]:
        lib = prefix + '-policy-' + implementation + '-' + obj + '.so'
        linked = run([linker, '-shared', '-Bsymbolic', '--defsym', 'ds=g', obj, '-o', lib])
        statuses[implementation] = {'link': linked.returncode, 'types': syms(lib) if not linked.returncode else {}}
    rows.append({'kind': 'i386-native-policy', 'obj': obj, **statuses})
for arch, qemu in [('s390', 'qemu-s390x-static'), ('loong', 'qemu-loongarch64-static')]:
    for flavor, ref in [('ld', '/usr/bin/ld' if arch == 's390' else '/workspace/.bald-tools/cross-binutils-2.44/usr/bin/loongarch64-linux-gnu-ld'), ('ld.lld', lld)]:
        # GNU control uses the bald GNU personality; actual GNU native refs
        # for target coverage are handled elsewhere in the campaign.
        if flavor == 'ld': ref = str(p / 'ld')
        statuses = {}
        for implementation, linker in [('candidate', str(links / flavor)), ('reference', ref)]:
            image = '-'.join([prefix, arch, flavor, implementation])
            result = run([linker, '-pie', '--no-dynamic-linker', arch+'m.o', arch+'d.o', '--defsym', 'ds=g_ifunc', '-o', image])
            statuses[implementation] = {'link': result.returncode}
            if not result.returncode: statuses[implementation]['exit'] = run([qemu, str(p/image)]).returncode
        rows.append({'kind': 'static-pie', 'arch': arch, 'flavor': flavor, **statuses})
for objects in [('rank-d.o', 'rank-m.o'), ('rank-m.o', 'rank-d.o')]:
    statuses = {}
    for implementation, linker in [('candidate', str(links/'ld.lld')), ('reference', lld)]:
        image = '-'.join([prefix, 'rank', objects[0], implementation])
        result = run([linker, '-pie', '--no-dynamic-linker', *objects, '--defsym', 'ds=g_ifunc', '-o', image])
        statuses[implementation] = {'link': result.returncode}
        if not result.returncode: statuses[implementation]['exit'] = run(['qemu-s390x-static', str(p/image)]).returncode
    rows.append({'kind': 'rank', 'objects': objects, **statuses})
(p/(prefix+'-verification.json')).write_text(json.dumps(rows, indent=2)+'\n')
failed = [row for row in rows if row['candidate'] != row['reference']]
print(json.dumps({'rows': len(rows), 'exact_matches': len(rows)-len(failed), 'mismatches': failed}, indent=2))
