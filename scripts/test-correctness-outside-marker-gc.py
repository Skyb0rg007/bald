#!/usr/bin/env python3
"""F735: DSO marker definitions nominate exports without GNU GC retention."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sys
import unittest

from correctness_completion_support import Audit, elf
from reference_lld import reference_lld

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('bald', type=Path)
parser.add_argument('--report', type=Path)
args, rest = parser.parse_known_args()
Audit.binary = args.bald.resolve()
sys.argv = [sys.argv[0], *rest]
ROWS = []


class MarkerGc(Audit):
    def library(self, kind, version='plain'):
        source = '.section .note.GNU-stack,"",@progbits\n'
        if kind == 'definition':
            source += '.section wsec,"aw"\n.globl first,last\nfirst:.long 5\nlast:\n'
            for internal, external in [('first', '__start_wsec'), ('last', '__stop_wsec')]:
                if version == 'plain':
                    source += f'.globl {external}\n.set {external},{internal}\n'
                else:
                    source += f'.symver {internal},{external}{"@@" if version == "default" else "@"}V1\n'
        else:
            source += ('.weak ' if kind == 'weak-reference' else '.globl ') + '__start_wsec\n'
            source += '.data\n.quad __start_wsec\n'
        obj = self.obj('library', source)
        script = self.root / 'version.ld'
        script.write_text('V1 { global: __start_wsec; __stop_wsec; local: *; };')
        lib = self.root / 'libmarkers.so'
        self.checked(['ld', '-shared', obj,
                      *(['--version-script=' + str(script)] if version != 'plain' else []),
                      '-o', lib])
        return lib

    def main(self, retention):
        source = self.root / 'main.c'
        source.write_text('#define _GNU_SOURCE\n#include <dlfcn.h>\n'
                          + ('' if retention == 'regular-definition' else 'extern int __start_wsec[];\n')
                          + ('int ' if retention == 'regular-definition' else 'static int ')
                          + '__attribute__((used,'
                          + ('retain,' if retention == 'retain' else '')
                          + 'section("wsec"))) '
                          + ('__start_wsec' if retention == 'regular-definition' else 'own') + '=6;\n'
                          'int main(int argc,char **argv){'
                          + ('if(argc==12345) return __start_wsec[0];' if retention == 'relocation' else '')
                          + 'int *p=dlsym(RTLD_DEFAULT,"__start_wsec");return p?*p:0;}\n')
        obj = self.root / 'main.o'
        self.checked(['gcc', '-O1', '-fPIE', '-ffunction-sections', '-fdata-sections',
                      '-c', source, '-o', obj])
        return obj

    def image(self, flavor, obj, lib, gc, reference, retention, asneeded=False, nostart=False,
              export_dynamic=False, allow_shlib=False):
        directory = self.root / (flavor + '-' + str(reference))
        directory.mkdir(exist_ok=True)
        binary = directory / ('ld' if flavor == 'bald' else 'ld.lld')
        if not binary.exists():
            binary.symlink_to((shutil.which('ld') if flavor == 'bald' else reference_lld(flavor))
                              if reference else self.binary)
        banner = self.checked([binary, '--version'])
        self.assertIn(b'GNU ld' if flavor == 'bald' else b'LLD', banner)
        script = self.root / 'keep.ld'
        script.write_text('SECTIONS { wsec : { KEEP(*(wsec)) } } INSERT AFTER .text;')
        output = directory / 'image'
        command = ['gcc', '-B' + str(directory) + '/', *(['-fuse-ld=lld'] if flavor == 'ld.lld' else []),
                   obj, '-Wl,--as-needed' if asneeded else '-Wl,--no-as-needed', lib,
                   *(['-Wl,--gc-sections'] if gc else []),
                   *(['-Wl,-z,nostart-stop-gc'] if nostart else []),
                   *(['-rdynamic'] if export_dynamic else []),
                   *(['-Wl,--allow-shlib-undefined'] if allow_shlib else []),
                   *(['-Wl,-T,' + str(script)] if retention == 'keep' else []),
                   '-Wl,-rpath,' + str(self.root), '-ldl', '-o', output]
        result = self.tool(command)
        self.assertNotIn(b'panicked', result.stderr)
        if result.returncode:
            self.assertIn(b'__start_wsec', result.stderr)
            observation = {'success': False}
            ROWS.append({'test': self.id(), 'flavor': flavor, 'reference': reference,
                         'gc': gc, 'retention': retention, 'as_needed': asneeded,
                         'status': result.returncode, 'stderr': result.stderr.decode(errors='replace')})
            return observation
        parsed = elf(output)
        runtime = self.tool([output])
        self.assertGreaterEqual(runtime.returncode, 0, runtime.stderr)
        observed = {'success': True, 'own_section': 'wsec' in parsed['sections'], 'runtime': runtime.returncode}
        ROWS.append({'test': self.id(), 'flavor': flavor, 'reference': reference,
                     'gc': gc, 'retention': retention, 'as_needed': asneeded, 'nostart_stop_gc': nostart,
                     'observation': observed, 'sha256': hashlib.sha256(output.read_bytes()).hexdigest()})
        return observed

    def compare_case(self, kind='definition', version='plain', retention='used', gc=True,
                     asneeded=False, export_dynamic=False, force_nostart=False, allow_shlib=False):
        lib, obj = self.library(kind, version), self.main(retention)
        for flavor in ['bald', 'ld.lld']:
            with self.subTest(kind=kind, version=version, retention=retention,
                              gc=gc, flavor=flavor, asneeded=asneeded):
                # LLD defaults to -z start-stop-gc; explicitly exercise the
                # retention edge policy for ordinary and DSO references.
                nostart = force_nostart or kind != 'definition' or retention == 'relocation'
                observations = [self.image(flavor, obj, lib, gc, reference, retention, asneeded,
                                            nostart, export_dynamic, allow_shlib)
                                for reference in [True, False]]
                self.assertEqual(*observations)

    def test_definition_nomination_and_gc_are_distinct(self):
        for version in ['plain', 'default', 'nondefault']:
            for gc in [False, True]:
                self.compare_case(version=version, gc=gc)

    def test_real_relocations_keep_and_retain_preserve_own_storage(self):
        for version in ['plain', 'default', 'nondefault']:
            for retention in ['relocation', 'keep', 'retain']:
                self.compare_case(version=version, retention=retention)

    def test_undefined_strong_and_weak_dso_references_are_retention_demand(self):
        for kind in ['strong-reference', 'weak-reference']:
            self.compare_case(kind=kind)

    def test_dropped_as_needed_definition_does_not_change_policy(self):
        for version in ['plain', 'default', 'nondefault']:
            self.compare_case(version=version, asneeded=True)

    def test_regular_object_definition_with_marker_spelling_is_an_ordinary_export(self):
        for version in ['plain', 'default', 'nondefault']:
            self.compare_case(version=version, retention='regular-definition')

    def test_export_dynamic_keeps_gnu_marker_sections_but_not_lld_synthetics(self):
        for version in ['plain', 'default']:
            self.compare_case(version=version, export_dynamic=True, force_nostart=True)

    def test_allow_shlib_undefined_keeps_the_reference_diagnostic_policy(self):
        self.compare_case(kind='strong-reference', allow_shlib=True)


if __name__ == '__main__':
    program = unittest.main(exit=False)
    success = program.result.wasSuccessful()
    if args.report:
        report = {'binary': str(Audit.binary),
                  'binary_sha256': hashlib.sha256(Audit.binary.read_bytes()).hexdigest(),
                  'methods': program.result.testsRun, 'success': success, 'rows': ROWS}
        args.report.parent.mkdir(parents=True, exist_ok=True)
        data = (json.dumps(report, indent=2) + '\n').encode()
        args.report.write_bytes(gzip.compress(data, mtime=0) if args.report.suffix == '.gz' else data)
    raise SystemExit(0 if success else 1)
