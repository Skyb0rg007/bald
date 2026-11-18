"""Pinned-LLVM-backed JSON schema cases shared by API and complete-link tests."""
import copy


def library(arch='arm64', name='/usr/lib/libTest.dylib'):
    return {'target_info': [{'target': arch + '-macos'}], 'install_names': [{'name': name}],
            'exported_symbols': [{'data': {'global': ['_foo']}}]}


def cases():
    rows = []

    def add(label, key, value, accepted, append=False):
        rows.append(dict(label=label, key=key, value=value, accepted=accepted, append=append))

    bad = [17, None, True, {}]
    for outer in ['exported_symbols', 'reexported_symbols']:
        for category in ['global', 'weak', 'thread_local', 'objc_class', 'objc_eh_type', 'objc_ivar']:
            for i, value in enumerate(bad):
                add(f'r10-{outer}-{category}-bad-{i}', outer, {'targets': ['x86_64-macos'], 'data': {category: ['_extra', value]}}, False, True)
            add(f'r10-{outer}-{category}-strings', outer, {'data': {category: ['_extra']}}, True, True)
            add(f'r10-{outer}-{category}-nonarray', outer, {'data': {category: 17}}, True, True)
        for section in ['data', 'text']:
            for i, value in enumerate([None, 17, [], 'bad']):
                add(f'r10-{outer}-{section}-shape-{i}', outer, {section: value}, False, True)
            add(f'r10-{outer}-{section}-empty-object', outer, {section: {}}, True, True)
        for label, record, accepted in [('empty', {}, False), ('target-only', {'targets': ['x86_64-macos']}, False),
                                        ('null', None, True), ('integer', 17, True), ('string', 'ignored', True),
                                        ('one-valid-section', {'data': {}, 'text': None}, True)]:
            add(f'r10-{outer}-record-{label}', outer, record, accepted, True)
    for outer, member in [('allowable_clients', 'clients'), ('reexported_libraries', 'names')]:
        for i, value in enumerate(bad):
            add(f'r10-{outer}-element-{i}', outer, [{member: [value]}], False)
        add(f'r10-{outer}-empty', outer, [{member: []}], True)
        add(f'r10-{outer}-nonarray', outer, [{member: 17}], True)
        add(f'r10-{outer}-nonrecord', outer, [17], True)
    for i, first in enumerate([{}, {'name': 17}, {'name': None}, {'name': False}, None, 17, 'bad', []]):
        add(f'r11-first-{i}', 'install_names', [first, {'name': '/usr/lib/libTest.dylib'}], False)
        add(f'r11-later-{i}', 'install_names', [{'name': '/usr/lib/libTest.dylib'}, first], True)
    add('r11-first-of-two', 'install_names', [{'name': '/usr/lib/libTest.dylib'}, {'name': '/unused'}], True)
    for i, value in enumerate([None, 17, {}, False, 'bad']):
        add(f'r12-target-info-shape-{i}', 'target_info', value, False)
    for i, value in enumerate([None, 17, {}, {'target': 17}, {'target': None}, {'target': 'arm64-macos', 'min_deployment': 'abc'}]):
        add(f'r12-target-record-after-{i}', 'target_info', [{'target': 'arm64-macos'}, value], False)
        add(f'r12-target-record-before-{i}', 'target_info', [value, {'target': 'arm64-macos'}], False)
    for value, accepted in [('11.0', True), ('1.2.3.4', True), ('1.2.3.4.5', True), ('1.2.3.1048576', False),
                            ('1.2.3.4.1024', False), ('4294967296', True), ('1..2', False), ('+1', False),
                            (' 1', False), ('1 ', False), ('', False), (42, True), (2.5, True), (None, True), (True, True), ({}, True)]:
        add(f'r12-deployment-{len(rows)}', 'target_info', [{'target': 'arm64-macos', 'min_deployment': value}], accepted)
    add('r12-unknown-target-skips-deployment', 'target_info', [{'target': 'arm64-macos'}, {'target': 'unknown-unknown', 'min_deployment': 'abc'}], True)
    add('r12-unknown-future-arch-skips-deployment', 'target_info', [{'target': 'arm64-macos'}, {'target': 'bald_unknown_arch-macos', 'min_deployment': 'abc'}], True)
    add('r12-known-arm64e-x1-validates-deployment', 'target_info', [{'target': 'arm64-macos'}, {'target': 'arm64e.x1-macos', 'min_deployment': 'abc'}], False)
    add('r12-signed-numeric-platform-is-unknown', 'target_info', [{'target': 'arm64-macos'}, {'target': 'arm64-<+1>', 'min_deployment': 'abc'}], True)
    add('r12-unknown-numeric-platform-skips-deployment', 'target_info', [{'target': 'arm64-macos'}, {'target': 'arm64-<4294967296>', 'min_deployment': 'abc'}], True)
    for key in ['current_versions', 'compatibility_versions']:
        for i, first in enumerate([17, None, 'bad', False, []]):
            add(f'r13-{key}-first-{i}', key, [first, {'version': '2.3.4'}], False)
            add(f'r13-{key}-later-{i}', key, [{'version': '2.3.4'}, first], True)
        for i, value in enumerate([17, 2.5, None, True, {}, [], '2.3.4', '+1.2', '1. 2', '1.256']):
            add(f'r13-{key}-value-{i}', key, [{'version': value}], not isinstance(value, str) or value == '2.3.4')
        add(f'r13-{key}-empty-mapping', key, [{}], True)
        add(f'r13-{key}-empty-array', key, [], True)
        add(f'r13-{key}-nonarray', key, {'version': 'bad'}, True)
    for i, first in enumerate([17, None, 'bad', False]):
        add(f'r15-flags-first-{i}', 'flags', [first], False)
        add(f'r15-flags-later-{i}', 'flags', [{}, first], True)
    for i, value in enumerate(bad):
        add(f'r15-attributes-element-{i}', 'flags', [{'attributes': [value]}], False)
    for i, value in enumerate([[], 17, None, {}, 'ignored', ['unknown_attribute'], ['not_app_extension_safe']]):
        add(f'r15-attributes-control-{i}', 'flags', [{'attributes': value}], True)
    for i, first in enumerate([17, None, 'bad', False, {}, {'umbrella': 17}, {'umbrella': None}, {'umbrella': False}, {'umbrella': []}]):
        add(f'r17-umbrella-record-{i}', 'parent_umbrellas', [first], False)
        add(f'r17-umbrella-later-{i}', 'parent_umbrellas', [{'umbrella': ''}, first], False)
    for i, value in enumerate([[], 17, None, {}, [{'umbrella': ''}], [{'umbrella': 'System'}]]):
        add(f'r17-umbrella-control-{i}', 'parent_umbrellas', value, True)
    for i, first in enumerate([17, None, 'bad', False, {}, {'abi': None}, {'abi': '8'}, {'abi': True}, {'abi': 1.5}, {'abi': 2**63}]):
        add(f'r17-abi-first-{i}', 'swift_abi', [first], False)
        add(f'r17-abi-later-{i}', 'swift_abi', [{'abi': 8}, first], True)
    for i, value in enumerate([[], 17, None, {}, [{'abi': -1}], [{'abi': 0}], [{'abi': 256}], [{'abi': 1.0}], [{'abi': 100.0}], [{'abi': 2**63 - 1}]]):
        add(f'r17-abi-control-{i}', 'swift_abi', value, True)
    return rows


def fixture(row, arch='arm64', scope='main'):
    main = library(arch)
    child_arch = arch if scope != 'excluded' else ('x86_64' if arch == 'arm64' else 'arm64')
    child = library(child_arch, '/usr/lib/libChild.dylib')
    subject = main if scope == 'main' else child
    value = copy.deepcopy(row['value'])
    # Keep schema cases independent of requested architecture; malformed record
    # selectors remain foreign to prove selection cannot bypass validation.
    if row['key'] == 'target_info':
        target_arch = child_arch if scope == 'excluded' else arch
        def swap(node):
            if isinstance(node, dict):
                return {k: (target_arch + '-macos' if k == 'target' and v == 'arm64-macos' else swap(v)) for k, v in node.items()}
            if isinstance(node, list): return [swap(v) for v in node]
            return node
        value = swap(value)
    if row['key'] in ['exported_symbols', 'reexported_symbols'] and isinstance(value, dict) and value.get('targets') == ['x86_64-macos']:
        value['targets'] = [('x86_64' if arch == 'arm64' else 'arm64') + '-macos']
    if row['key'] == 'install_names' and scope != 'main':
        for record in value:
            if isinstance(record, dict) and record.get('name') == '/usr/lib/libTest.dylib': record['name'] = '/usr/lib/libChild.dylib'
    if row['append']:
        subject.setdefault(row['key'], []).append(value)
    else:
        subject[row['key']] = value
    root = {'tapi_tbd_version': 5, 'main_library': main}
    if scope != 'main': root['libraries'] = [child]
    return root
