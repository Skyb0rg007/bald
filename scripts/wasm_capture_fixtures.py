"""Documented native/archive stress shapes for regenerated-wasm-v1."""


def chains(builder, name, units, count, depth, *, debug=False):
    objects = []
    for unit in range(units):
        lines = []
        for index in range(count):
            previous = f'f{unit}_{index-1}()' if index else '0'
            lines.append(f'int d{unit}_{index}={index}; __attribute__((noinline)) '
                         f'int f{unit}_{index}(void){{return d{unit}_{index}+{previous};}}')
        if unit == 0:
            lines.extend(f'extern int f{other}_{depth}(void);' for other in range(1, units))
            lines.append('int result(void){return '+'+'.join(f'f{other}_{depth}()' for other in range(units))+';}')
        objects.append(builder.compile(f'{name}-{unit}', '\n'.join(lines), flags=['-g'] if debug else []))
    return objects, units*depth*(depth+1)//2


def normal(builder):
    for name, units, count, depth in [('dense', 8, 2000, 1999), ('mostly-dead', 8, 4000, 8),
                                      ('many-small', 256, 32, 31), ('debug-stripped', 8, 2000, 1999)]:
        objects, expected = chains(builder, name, units, count, depth, debug=name == 'debug-stripped')
        builder.add(name, objects, expected, shape={'objects': units, 'functions_per_object': count,
                                                   'live_chain_depth': depth})
        if name == 'many-small':
            archive = builder.archive('small-members', objects[1:])
            builder.add('archive-dense', [objects[0], archive], expected, family='archive',
                        shape={'members': 255, 'selected_members': 255})
            root = builder.compile('sparse-root', 'extern int f1_31(void); int result(void){return f1_31();}')
            builder.add('archive-sparse', [root, archive], 31*32//2, family='archive',
                        shape={'members': 255, 'selected_members': 1})

    count = 512
    obj = builder.compile('segments', '\n'.join(f'volatile int d{i}={i+1};' for i in range(count))+
                          '\nint result(void){return '+'+'.join(f'd{i}' for i in range(count))+';}')
    builder.add('data-segments', [obj], count*(count+1)//2, flags=['--no-merge-data-segments'],
                family='data', shape={'unmerged_segments': count})
    builder.shape_check('data-segments', count)

    objects = []
    for unit in range(2):
        # An escaping function pointer forces emission of every weak template
        # definition; both objects contain the same 4,000 COMDAT groups.
        source = ('template<int N> __attribute__((noinline)) int f(){return N;}\n'
                  f'int (*volatile p{unit}[])()={{'+','.join(f'f<{i}>' for i in range(4000))+'};\n'
                  f'extern "C" int unit{unit}(){{int n=0;for(int i=0;i<4000;i++)n+=p{unit}[i]();return n;}}')
        objects.append(builder.compile('comdat-'+str(unit), source, cpp=True))
    root = builder.compile('comdat-root', 'extern int unit0(void),unit1(void); int result(void){return unit0()+unit1();}')
    builder.add('comdat-final', [root, *objects], 2*3999*4000//2, family='templates-comdat', language='C++',
                shape={'duplicate_definitions': 4000})

    count = 4096
    source = '\n'.join(f'__attribute__((noinline)) int f{i}(void){{return {i};}}' for i in range(count))
    source += '\nint (*volatile functions[])(void)={'+','.join(f'f{i}' for i in range(count))+'};'
    source += f'\nint result(void){{int n=0;for(int i=0;i<{count};i++)n+=functions[i]();return n;}}'
    builder.add('function-table', [builder.compile('table', source)], count*(count-1)//2,
                family='relocations', shape={'table_entries': count})

    source = 'volatile int sum;\n'+'\n'.join(
        f'__attribute__((constructor)) void ctor{i}(void){{sum+={i+1};}}' for i in range(512))
    source += '\nint result(void){return sum;}'
    builder.add('constructors', [builder.compile('ctors', source)], 512*513//2, family='initialization',
                shape={'constructors': 512})

    source = '\n'.join(f'_Thread_local volatile int t{i}={i+1};' for i in range(1024))
    source += '\nint result(void){return '+'+'.join(f't{i}' for i in range(1024))+';}'
    builder.add('tls-single-thread', [builder.compile('tls', source)], 1024*1025//2,
                family='tls', shape={'tls_variables': 1024})
    source = 'int n=41; int result(void){return __atomic_fetch_add(&n,1,__ATOMIC_SEQ_CST)+1;}'
    builder.add('shared-memory', [builder.compile('shared', source, flags=['-matomics', '-mbulk-memory'])],
                flags=['--shared-memory', '--max-memory=16777216'], family='shared-memory')


def large(builder):
    for name, units in [('large-code-below', 24), ('large-code-above', 32)]:
        objects, expected = chains(builder, name, units, 2000, 1999)
        builder.add(name, objects, expected, shape={'objects': units, 'functions_per_object': 2000,
                                                 'code_boundary': 'below' if units == 24 else 'above'})
        builder.shape_check('code-below' if units == 24 else 'code-above', 1024*1024)
        if units == 32:
            archive = builder.archive('large-all', objects)
            builder.add('large-code-archive', [archive], expected, family='archive', shape={'members': units})
            tail = builder.archive('large-tail', objects[1:])
            builder.add('large-code-archive-tail', [objects[0], tail], expected,
                        family='archive', shape={'members': units-1})
            partial = builder.directory/'large-combined.o'
            builder.run([builder.tools['lld'], '-r', *objects, '-o', partial])
            builder.track(partial)
            builder.add('large-code-partial', [str(partial)], expected, family='large-partial',
                        shape={'combined_objects': units})
