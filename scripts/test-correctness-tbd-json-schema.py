#!/usr/bin/env python3
"""F7 JSON schemas: complete LLVM/Bald links and retained/fresh comparisons."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho
from tbd_json_schema_cases import cases, fixture, library

REFERENCE_ONLY = False
EVIDENCE = None


def dependencies(path):
    output = []
    for command, data in macho(path)['commands']:
        if command in [0xc, 0x80000018, 0x8000001f, 0x80000023]:
            offset, _, current, compat = struct.unpack_from('<IIII', data, 8)
            output.append((data[offset:].split(b'\0', 1)[0].decode(), current, compat))
    return sorted(output)


class JsonSchemas(Audit):
    def test_referenced_child_identity_and_version_commands(self):
        observations = []
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', arch + '-apple-macos11')
            flags = ['-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13', '-install_name', '/consumer', '-no_uuid']
            stub = self.root / 'provider.tbd'
            for case in cases():
                if case['key'] not in ['install_names', 'current_versions', 'compatibility_versions']:
                    continue
                with self.subTest(arch=arch, case=case['label']):
                    root = fixture(case, arch, 'inlined')
                    root['main_library']['exported_symbols'] = []
                    root['main_library']['reexported_libraries'] = [{'names': ['/usr/lib/libChild.dylib']}]
                    stub.write_text(json.dumps(root))
                    reference, ref = self.link('ld64.lld', [obj, stub], flags, output='reference', reference=True)
                    self.assertEqual(reference.returncode == 0, case['accepted'], reference.stderr.decode())
                    record = dict(arch=arch, case=case['label'], accepted=case['accepted'])
                    if case['accepted']:
                        record['dependencies'] = dependencies(ref)
                        self.assertTrue(any(name == '/usr/lib/libChild.dylib' for name, _, _ in record['dependencies']))
                    if not REFERENCE_ONLY:
                        image, diagnostic = self.compare('ld64.lld', [obj, stub], flags, success=case['accepted'])
                        if not case['accepted']: self.assertIn('invalid ', diagnostic)
                        if case['accepted']:
                            self.assertEqual(dependencies(image), dependencies(ref))
                    observations.append(record)
        if EVIDENCE:
            EVIDENCE.mkdir(parents=True, exist_ok=True)
            (EVIDENCE / ('referenced-child-reference.json.gz' if REFERENCE_ONLY else 'referenced-child-full.json.gz')).write_bytes(gzip.compress(json.dumps(observations, indent=2).encode(), mtime=0))
        print(f'{len(observations)} referenced child identity/version scenarios passed', flush=True)

    def test_target_recognition_deployment_policy(self):
        # These probe the pinned reader, independently of the helper's table.
        arches = ['i386', 'x86_64', 'x86_64h', 'armv4t', 'armv6', 'armv5', 'armv7', 'armv7s', 'armv7k', 'armv6m', 'armv7m', 'armv7em', 'armv8m.main', 'armv8m.base', 'armv8.1m.main', 'arm64', 'arm64e', 'arm64e.x1', 'arm64_32', 'riscv32', 'bald_unknown_arch']
        platforms = ['macos', 'ios', 'tvos', 'watchos', 'bridgeos', 'maccatalyst', 'ios-simulator', 'tvos-simulator', 'watchos-simulator', 'driverkit', 'xros', 'xros-simulator', '<1>', '<4294967296>', 'unknown', '<+1>', '<-1>', '<01>', '< 1>']
        obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', 'arm64-apple-macos11')
        flags = ['-arch', 'arm64', '-dylib', '-platform_version', 'macos', '13', '13', '-install_name', '/consumer', '-no_uuid']
        stub = self.root / 'provider.tbd'
        observations = []
        for target in [arch + '-macos' for arch in arches] + ['arm64-' + platform for platform in platforms]:
            with self.subTest(target=target):
                root = {'tapi_tbd_version': 5, 'main_library': library()}
                root['main_library']['target_info'].append({'target': target, 'min_deployment': 'abc'})
                stub.write_text(json.dumps(root))
                reference, ref = self.link('ld64.lld', [obj, stub], flags, output='reference', reference=True)
                accepted = reference.returncode == 0
                if not accepted: self.assertIn('invalid min_deployment', reference.stderr.decode())
                if not REFERENCE_ONLY:
                    image, diagnostic = self.compare('ld64.lld', [obj, stub], flags, success=accepted)
                    if accepted: self.assertEqual(dependencies(image), dependencies(ref))
                    else: self.assertIn('invalid min_deployment', diagnostic)
                observations.append(dict(target=target, accepted=accepted))
        if EVIDENCE:
            EVIDENCE.mkdir(parents=True, exist_ok=True)
            (EVIDENCE / ('target-recognition-reference.json.gz' if REFERENCE_ONLY else 'target-recognition-full.json.gz')).write_bytes(gzip.compress(json.dumps(observations, indent=2).encode(), mtime=0))
        print(f'{len(observations)} target-recognition deployment controls passed', flush=True)

    def test_valid_client_access_and_denied_controls(self):
        observations = []
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', arch + '-apple-macos11')
            flags = ['-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13', '-install_name', '/consumer', '-no_uuid']
            stub = self.root / 'provider.tbd'
            root = {'tapi_tbd_version': 5, 'main_library': library(arch)}
            # Add a real restriction to an otherwise valid library.
            root['main_library']['allowable_clients'] = [{'clients': ['Allowed']}]
            stub.write_text(json.dumps(root))
            for client in ['Allowed', 'Denied', 'Allowed']:
                reference, ref = self.link('ld64.lld', [obj, stub], [*flags, '-client_name', client], output='reference', reference=True)
                self.assertEqual(reference.returncode == 0, client == 'Allowed', reference.stderr.decode())
                if not REFERENCE_ONLY:
                    image, _ = self.compare('ld64.lld', [obj, stub], [*flags, '-client_name', client], success=client == 'Allowed')
                    if client == 'Allowed': self.assertEqual(dependencies(image), dependencies(ref))
                observations.append(dict(arch=arch, client=client, accepted=client == 'Allowed'))
        if EVIDENCE:
            EVIDENCE.mkdir(parents=True, exist_ok=True)
            (EVIDENCE / ('client-reference.json.gz' if REFERENCE_ONLY else 'client-full.json.gz')).write_bytes(gzip.compress(json.dumps(observations, indent=2).encode(), mtime=0))
        print(f'{len(observations)} client access scenarios passed', flush=True)

    def test_schema_matrix(self):
        observations = []
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('main', '.data\n.globl _root\n_root: .quad _foo\n', arch + '-apple-macos11')
            flags = ['-arch', arch, '-dylib', '-platform_version', 'macos', '13', '13', '-install_name', '/consumer', '-no_uuid']
            stub = self.root / 'provider.tbd'
            for scope in ['main', 'inlined', 'excluded']:
                for case in cases():
                    with self.subTest(arch=arch, scope=scope, case=case['label']):
                        text = json.dumps(fixture(case, arch, scope))
                        stub.write_text(text)
                        reference, ref = self.link('ld64.lld', [obj, stub], flags, output='reference', reference=True)
                        self.assertEqual(reference.returncode == 0, case['accepted'], reference.stderr.decode())
                        record = dict(arch=arch, scope=scope, case=case['label'], accepted=case['accepted'],
                                      reference_status=reference.returncode)
                        if reference.returncode == 0:
                            record['dependencies'] = dependencies(ref)
                        else:
                            self.assertIn('invalid ', reference.stderr.decode())
                            record['diagnostic'] = reference.stderr.decode().replace(str(self.root), '$WORK')
                        if not REFERENCE_ONLY:
                            image, diagnostic = self.compare('ld64.lld', [obj, stub], flags, success=case['accepted'])
                            if not case['accepted']: self.assertIn('invalid ', diagnostic)
                            if case['accepted']:
                                self.assertEqual(dependencies(image), dependencies(ref))
                            record['candidate_checked'] = True
                        observations.append(record)
        if EVIDENCE:
            EVIDENCE.mkdir(parents=True, exist_ok=True)
            (EVIDENCE / ('reference-only.json.gz' if REFERENCE_ONLY else 'full-links.json.gz')).write_bytes(
                gzip.compress(json.dumps(observations, indent=2).encode(), mtime=0))
        print(f'{len(observations)} JSON schema image scenarios passed', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path)
    parser.add_argument('--reference-only', action='store_true')
    parser.add_argument('--evidence-dir', type=Path)
    args = parser.parse_args()
    REFERENCE_ONLY, EVIDENCE = args.reference_only, args.evidence_dir
    if not REFERENCE_ONLY and not args.binary:
        parser.error('binary is required unless --reference-only is used')
    Audit.binary = (args.binary or Path('/tmp/unused-bald')).resolve()
    unittest.main(argv=[sys.argv[0]])
