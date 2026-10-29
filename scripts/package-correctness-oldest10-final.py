#!/usr/bin/env python3
"""Bind passing oldest-ten component proofs to actual methods and shipping hashes."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import subprocess


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shipping', type=int, required=True)
    args = parser.parse_args()
    scripts = Path(__file__).resolve().parent
    root = scripts / 'results/correctness-oldest10-2026-10-29'
    label = 'shipping' + str(args.shipping)
    assert not (root / 'qualification.json').exists(), 'preserve completed proof'
    scope = json.loads((root / 'scope.json').read_text())
    candidate = json.loads((root / (label + '-artifacts.json')).read_text())
    source = candidate['source_commit']
    checks = root / ('checks' + str(args.shipping) + '.json')
    check_data = json.loads(checks.read_text())
    assert check_data['status'] == 'passed' and check_data['source_commit'] == source
    audit_path = root / label / 'counter-audit.json'
    audit = json.loads(audit_path.read_text())
    assert audit['pass'] and audit['source_commit'] == source
    assert audit['unmultiplexed_required'] is True
    assert audit['cells'] == audit['passing_cells'] == 408
    artifacts = {}
    for arm, name in [('baseline', 'baseline-artifacts.json'), ('candidate', label + '-artifacts.json')]:
        path = root / name
        manifest = json.loads(path.read_text())
        verified = {}
        for binary, entry in manifest['binaries'].items():
            actual = Path(entry['path'])
            assert digest(actual) == entry['sha256']
            verified[binary] = {'sha256': entry['sha256'], 'bytes': actual.stat().st_size}
        assert len(verified) == 5
        artifacts[arm] = {'manifest': name, 'manifest_sha256': digest(path),
                          'binaries_after_qualification': verified}
    proof_paths = {'root': f'root/{label}/summary.json', 'elf': f'elf/{label}/qualification.json',
                   'formats': f'formats/{label}/summary.json', 'pe': f'pe/{label}-qualification.json',
                   'prior_scripts': f'prior-scripts/{label}/summary.json',
                   'incoming_named_merge': f'incoming-named-merge/{label}/summary.json',
                   'pe_icf': f'pe-icf/{label}/summary.json'}
    proofs = {}
    executed_harnesses = {}
    for partition, name in proof_paths.items():
        path = root / name
        data = json.loads(path.read_text())
        assert data['status'] == 'passed', name
        if partition in ['root', 'prior_scripts', 'formats']:
            bound_source = data['manifests']['candidate']['data']['source_commit']
        elif partition == 'pe':
            bound_source = data['manifests']['candidate']['source_commit']
        else:
            bound_source = data['source_commit']
        assert bound_source == source, (name, bound_source, source)
        proofs[partition] = {'path': name, 'sha256': digest(path)}
        if partition in ['root', 'formats']:
            executed_harnesses[partition] = data['harnesses']
        elif partition == 'elf':
            executed_harnesses[partition] = json.loads((path.parent / 'correctness.json').read_text())['harnesses']
        elif partition == 'pe':
            route_audit = json.loads((path.parent / (label + '-functional-route-audit.json')).read_text())
            expected_sha = digest(scripts / 'test-correctness-oldest10-pe.py')
            assert all(row['harness_sha256'] == [expected_sha] for row in route_audit.values())
            executed_harnesses[partition] = {'test-correctness-oldest10-pe.py': expected_sha}
    findings = {issue: {'status': 'passed', 'methods': [], 'frontends': ['native', 'universal']}
                for issue in scope['ids']}
    for partition in ['root', 'elf', 'formats', 'pe']:
        path = scripts / ('test-correctness-oldest10-' + partition + '.py')
        assert executed_harnesses[partition][path.name] == digest(path), path
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_'):
                match = re.search(r'[fF](130[1-9]|1310)(?:_|$)', node.name)
                if match:
                    findings['F' + match[1]]['methods'].append({
                        'script': str(path.relative_to(scripts.parent)), 'method': node.name,
                        'harness_sha256': digest(path), 'proof': proofs[partition]})
    assert all(row['methods'] for row in findings.values())
    assert sum(len(row['methods']) for row in findings.values()) == 27
    coverage = {'status': 'passed', 'source_commit': source, 'scope': scope['ids'],
                'primary_methods_per_frontend': 27, 'findings': findings}
    (root / 'coverage.json').write_text(json.dumps(coverage, indent=2) + '\n')
    command = ['git', 'diff', '--exit-code', source, 'HEAD', '--', 'crates', 'Cargo.toml', 'Cargo.lock', 'fuzz', '.cargo']
    subprocess.run(command, check=True)
    working_tree_command = ['git', 'diff', '--exit-code', source, '--', 'crates', 'Cargo.toml', 'Cargo.lock', 'fuzz', '.cargo']
    subprocess.run(working_tree_command, check=True)
    status = subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all', '--',
                                      'crates', 'Cargo.toml', 'Cargo.lock', 'fuzz', '.cargo'], text=True)
    assert not status, status
    result = {'status': 'passed', 'source_commit': source, 'scope': scope['ids'], 'agents': 4,
              'artifacts': artifacts, 'partition_proofs': proofs,
              'coverage': {'path': 'coverage.json', 'sha256': digest(root / 'coverage.json')},
              'performance': {'cells': 408, 'pairs_per_cell': 15, 'positive_observations': 12240,
                              'strict_limit_percent': 1, 'maximum_change_percent': audit['maximum_change_percent'],
                              'counter_audit': {'path': str(audit_path.relative_to(root)), 'sha256': digest(audit_path)}},
              'checks': {'path': checks.name, 'sha256': digest(checks)},
              'new_inherited_findings': [{'id': 'F1406', 'status': 'open; outside frozen ten',
                  'proof': 'elf/inherited-global-section-root-gap.json'},
                  {'id': 'F1407', 'status': 'open; outside frozen ten',
                   'origin': 'incoming main section-address feature 761ad509c7',
                   'proof': 'pe/incoming-section-address-gap.json',
                   'sha256': digest(root / 'pe/incoming-section-address-gap.json')}],
              'ci_dispatched_or_rerun': False,
              'source_equivalence': {'qualified_production_source': source, 'command': command,
                  'working_tree_command': working_tree_command, 'untracked_production_files': [], 'exit_status': 0}}
    (root / 'qualification.json').write_text(json.dumps(result, indent=2) + '\n')
    print('Qualified all ten findings and 408 instruction gates at', source)


if __name__ == '__main__':
    main()
