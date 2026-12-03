#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Coverage, provenance and statistical acceptance tests; no counters required."""
import copy
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

from script_support import load_script


def load(name):
    return load_script(name+'.py', name)


score = load('bench-wasm-scorecard')
prepare = load('prepare-wasm-benchmarks')
importer = load('import-wasm-benchmarks')
applications = load('prepare-wasm-application-benchmarks')
standard = load('prepare-wasm-scorecard')
import wasm_benchmark_suite as suite


def report(bald=1, competitor=2):
    def values(wall):
        return {'elapsed_seconds': [wall]*6, 'median_elapsed_seconds': wall,
                'instructions': [100]*6, 'median_instructions': 100,
                'total_instructions': [100]*6, 'median_total_instructions': 100,
                'total_counter_running_percent': [100]*6,
                'counter_running_percent': [100]*6, 'output_bytes': 20, 'output_sha256': 'output'}
    return {'status': 'completed', 'samples_per_metric': 6, 'fingerprints': {'linker': 'same'},
            'cases': [{'name': 'test', 'threads': 16, 'metadata': {'family': 'archive'},
                       'preflight': {k: {'status': 'passed', 'output_sha256': 'output'} for k in ['bald', 'lld']},
                       'results': {'bald': values(bald), 'lld': values(competitor)}}]}


class Scorecard(unittest.TestCase):
    def scope(self, names=suite.STANDARD, **kwargs):
        return suite.campaign_scope([{'name': name} for name in names],
                                    kwargs.pop('threads', suite.THREADS),
                                    kwargs.pop('samples', 12), kwargs.pop('confirmation_samples', 24),
                                    kwargs.pop('rss_samples', 3), kwargs.pop('bootstraps', 4000), **kwargs)

    def test_standard_requires_rust_lto_large_and_every_application(self):
        self.assertEqual(len(suite.STANDARD), 49)
        self.assertEqual(self.scope(), 'standard')
        for name in ['core-rust-collections', 'core-lto-full', 'core-lto-thin',
                     *suite.LARGE, *suite.APPLICATIONS]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'incomplete standard'):
                self.scope([case for case in suite.STANDARD if case != name])
        with self.assertRaisesRegex(ValueError, 'undeclared workloads'):
            self.scope([*suite.STANDARD, 'extra'])

    def test_old_capture_consolidation_preserves_contracts_and_provenance(self):
        source = {'cases': [{'name': name, 'arguments': {'bald': [name]},
                             'checks': [{'command': ['check', name]}]}
                            for name in (*suite.CAPTURED, *suite.SUPERSEDED_CAPTURED)],
                  'input_sha256': {'original-input': 'digest'},
                  'arms': {'bald': {'command': ['bald-wasm']}}}
        original = copy.deepcopy(source)
        selected = standard.select_capture_cases(source, suite.CAPTURED)
        self.assertEqual(source, original)
        self.assertEqual(selected['cases'], original['cases'][:len(suite.CAPTURED)])
        self.assertEqual(selected['input_sha256'], original['input_sha256'])
        self.assertEqual(selected['arms'], original['arms'])
        self.assertEqual(standard.select_capture_cases(selected, suite.CAPTURED), selected)
        for old, replacement in suite.SUPERSEDED_CAPTURED.items():
            self.assertNotIn(old, suite.STANDARD)
            self.assertIn(replacement, suite.STANDARD)
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, 'undeclared workloads'):
                self.scope([*suite.STANDARD, old])
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, 'incomplete standard'):
                self.scope([name for name in suite.STANDARD if name != replacement])

    def test_capture_consolidation_rejects_missing_duplicate_and_unknown_cases(self):
        cases = [{'name': name} for name in suite.CAPTURED]
        for invalid in (cases[1:], cases + cases[:1], cases + [{'name': 'unexpected'}],
                        cases + [{'name': 'tiny'}, {'name': 'tiny'}]):
            with self.subTest(cases=invalid), self.assertRaises(ValueError):
                standard.select_capture_cases({'cases': invalid}, suite.CAPTURED)
        with self.assertRaisesRegex(ValueError, 'undeclared workloads'):
            standard.select_capture_cases(
                {'cases': [{'name': name} for name in (*suite.LARGE, 'tiny')]}, suite.LARGE)

    def test_reduced_sampling_cannot_claim_standard_scope(self):
        self.assertEqual(self.scope(['core-startup'], selected=True), 'standard-selection')
        self.assertEqual(self.scope(['core-startup'], selected=True, preflight=True), 'standard-selection-preflight')
        self.assertEqual(self.scope(['core-startup'], selected=True, threads=[16]), 'diagnostic')
        self.assertEqual(self.scope(threads=[16]), 'diagnostic')
        for kwargs in [{'samples': 6}, {'confirmation_samples': 12}, {'rss_samples': 0}, {'bootstraps': 100}]:
            self.assertEqual(self.scope(**kwargs), 'diagnostic')
            self.assertEqual(self.scope(['core-startup'], selected=True, **kwargs), 'diagnostic')
        self.assertEqual(self.scope(preflight=True), 'standard-preflight')
        self.assertEqual(self.scope(suite.SMOKE, smoke=True, preflight=True), 'ci-smoke')
        with self.assertRaisesRegex(ValueError, 'incomplete standard'):
            self.scope(['core-startup'], smoke=True)

    def test_host_config_cannot_select_away_required_corpus_parts(self):
        config = {'tools': dict.fromkeys(['clang', 'cxx', 'ar', 'lld', 'node', 'rustc'], '/tool'),
                  'arms': dict.fromkeys(['bald', 'lld', 'wild'], {}),
                  'capture_arms': dict.fromkeys(['bald', 'lld', 'wild'], '-'),
                  'normal_manifest': '/normal.json', 'large_manifest': '/large.json',
                  'application_report': '/apps.json', 'sdk': '/sdk'}
        standard.validate_config(config)
        for key in config:
            with self.subTest(key=key), self.assertRaises(ValueError):
                standard.validate_config({k: v for k, v in config.items() if k != key})
        with self.assertRaisesRegex(ValueError, 'rustc'):
            standard.validate_config({**config, 'tools': {k: v for k, v in config['tools'].items() if k != 'rustc'}})

    def summarize(self, primary=None, confirmation=None, arms=('bald', 'lld'), baseline=None):
        return score.summarize({'primary': primary or report(), 'confirmation': confirmation or report()},
                               'bald', arms, baseline, bootstraps=100)

    def test_independent_confirmed_win(self):
        result = self.summarize()
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['confirmed_comparisons'][0]['classification'], 'win')
        self.assertEqual(result['passes']['confirmation']['comparisons'][0]['reference_over_competitor'], .5)
        self.assertTrue(any(x['stratum'] == 'archive' for x in result['passes']['primary']['aggregates']))

    def test_reversal_does_not_confirm_primary_win(self):
        result = self.summarize(confirmation=report(3, 2))
        self.assertEqual(result['confirmed_comparisons'][0]['classification'], 'inconclusive')

    def test_noisy_point_lead_is_not_a_confident_win(self):
        primary = report()
        primary['cases'][0]['results']['bald']['elapsed_seconds'] = [.1, 4, .1, 4, .1, 4]
        primary['cases'][0]['results']['bald']['median_elapsed_seconds'] = 2.05
        result = self.summarize(primary, copy.deepcopy(primary))
        self.assertEqual(result['confirmed_comparisons'][0]['classification'], 'inconclusive')

    def test_unsupported_and_unconfigured_arms_stay_in_denominator(self):
        primary = report()
        primary['cases'][0]['preflight']['lld'] = {'status': 'link-failed'}
        del primary['cases'][0]['results']['lld']
        result = self.summarize(primary, copy.deepcopy(primary), arms=('bald', 'lld', 'wild'))
        self.assertEqual(len(result['confirmed_comparisons']), 2)
        self.assertTrue(all(x['classification'] == 'unavailable' for x in result['confirmed_comparisons']))
        self.assertEqual(result['passes']['primary']['coverage'][0]['arms']['wild'], 'not-configured')
        self.assertFalse(result['passes']['primary']['aggregates'])

    def test_invalid_reference_fails_campaign(self):
        primary = report()
        primary['cases'][0]['preflight']['bald'] = {'status': 'runtime-failed'}
        del primary['cases'][0]['results']['bald']
        self.assertEqual(self.summarize(primary)['status'], 'failed')

    def test_missing_or_duplicate_confirmation_cells_rejected(self):
        for rows in ([], report()['cases'] * 2):
            confirmation = report()
            confirmation['cases'] = rows
            with self.assertRaises(ValueError):
                self.summarize(confirmation=confirmation)

    def test_changed_inputs_and_outputs_between_passes_rejected(self):
        confirmation = report()
        confirmation['fingerprints']['linker'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'tool changed'):
            self.summarize(confirmation=confirmation)
        confirmation = report()
        confirmation['cases'][0]['preflight']['bald']['output_sha256'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'output changed'):
            self.summarize(confirmation=confirmation)

    def test_baseline_guards_apply_even_when_wall_time_wins(self):
        primary = report()
        primary['cases'][0]['results']['bald']['median_total_instructions'] = 104
        primary['cases'][0]['results']['bald']['total_instructions'] = [104]*6
        result = self.summarize(primary, baseline='lld')
        self.assertEqual(result['status'], 'failed')
        self.assertTrue(any('median_total_instructions' in x for x in result['failures']))

    def test_total_instruction_guard_keeps_both_ratios_and_rejects_mixed_passes(self):
        def inclusive():
            value = report()
            for arm, item in value['cases'][0]['results'].items():
                user, total = (500, 300) if arm == 'bald' else (100, 1000)
                item.update(instructions=[user]*6, median_instructions=user,
                            total_instructions=[total]*6, median_total_instructions=total,
                            total_counter_running_percent=[100]*6)
            return value
        result = self.summarize(inclusive(), confirmation=inclusive(), baseline='lld')
        self.assertEqual(result['status'], 'completed')
        comparison = result['passes']['primary']['comparisons'][0]
        self.assertEqual(comparison['instruction_ratio'], 5)
        self.assertEqual(comparison['total_instruction_ratio'], .3)
        self.assertEqual(comparison['instruction_guard_event'], 'instructions')
        incomplete = report()
        del incomplete['cases'][0]['results']['bald']['total_instructions']
        with self.assertRaisesRegex(ValueError, 'incomplete total instruction records'):
            self.summarize(inclusive(), confirmation=incomplete, baseline='lld')
        damaged = inclusive()
        damaged['cases'][0]['results']['bald']['total_counter_running_percent'] = []
        with self.assertRaisesRegex(ValueError, 'incomplete total counters'):
            self.summarize(damaged, confirmation=inclusive(), baseline='lld')

    def test_incomplete_counters_and_nonfinite_samples_rejected(self):
        for metric, value in [('counter_running_percent', 98), ('elapsed_seconds', float('nan'))]:
            primary = report()
            primary['cases'][0]['results']['bald'][metric][0] = value
            with self.assertRaises(ValueError):
                self.summarize(primary)

    def test_merge_preserves_inputs_and_rejects_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'manifest.json'
            manifest = {'scope': 'test', 'arms': {'bald': {'command': ['bald']}},
                        'input_sha256': {}, 'cases': [{'name': 'one'}]}
            path.write_text(json.dumps(manifest))
            merged = score.merge_manifests([path])
            self.assertIn(str(path.resolve()), merged['input_sha256'])
            with self.assertRaisesRegex(ValueError, 'duplicate workload'):
                score.merge_manifests([path, path])
            other = Path(tmp)/'other.json'
            manifest['arms']['bald']['command'] = ['different-binary']
            other.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'conflicting arms'):
                score.merge_manifests([path, other])

    def test_capture_import_preserves_missing_arguments_and_requires_explicit_maps(self):
        source = {'arms': {'after': {}, 'wild-head': {}}, 'cases': [
            {'name': 'captured', 'arguments': {'after': ['--no-entry', 'captured.o']}, 'checks': [{'command': ['node']}]}
        ]}
        arms = {'bald': {'command': ['new-bald']}, 'wild': {'command': ['wild']}}
        result = importer.adapt(source, arms, {'bald': 'after', 'wild': 'wild-head'},
                                {'captured': {'language': 'Rust'}})
        self.assertEqual(result['cases'][0]['arguments'], {'bald': ['--no-entry', 'captured.o']})
        self.assertEqual(result['cases'][0]['metadata']['language'], 'Rust')
        with self.assertRaises(ValueError):
            importer.adapt(source, arms, {'bald': 'after'}, {})
        with self.assertRaises(ValueError):
            importer.adapt(source, arms, {'bald': 'after', 'wild': 'absent'}, {})

    def test_application_capture_retains_flags_and_rebinds_output_threads(self):
        case = {'case': 'emscripten-json-64-native', 'commands': {'after': {'final':
            ['old-linker', '-flavor', 'wasm', '--threads=2', '-L/library', 'app.o', '-o', 'old.wasm']}}}
        converted = applications.convert(case, {'bald': {}}, Path('/sdk'), Path('/node'), Path('/check'))
        self.assertEqual(converted['arguments']['bald'], ['-L/library', 'app.o', '--threads={threads}'])
        self.assertEqual(converted['metadata']['width'], 64)
        self.assertEqual(converted['checks'][0]['stdout'], 'json=ok\n')
        case['case'] = 'unknown-application'
        with self.assertRaises(ValueError):
            applications.convert(case, {'bald': {}}, Path('/sdk'), Path('/node'), Path('/check'))

    def test_post_link_runtime_check_cannot_rewrite_measured_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdk = root/'sdk/upstream/emscripten'
            sdk.mkdir(parents=True)
            emcc = sdk/'emcc'
            emcc.write_text('#!'+sys.executable+'\nfrom pathlib import Path\nimport sys\nPath(sys.argv[2]).write_bytes(b"rewritten")\n')
            emcc.chmod(0o755)
            node = root/'node'
            node.write_text('#!'+sys.executable+'\nprint("lua=ok")\n')
            node.chmod(0o755)
            module = root/'measured.wasm'
            module.write_bytes(b'original measured output')
            result = subprocess.run([sys.executable, str(Path(__file__).parent/'fixtures/wasm-bench/check-emscripten.py'),
                                     str(root/'sdk'), str(node), str(module), '32', 'lua'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, 'lua=ok\n')
            self.assertEqual(module.read_bytes(), b'original measured output')

    def test_requested_grid_rejects_cells_missing_from_both_passes(self):
        manifest = {'cases': [{'name': 'test'}, {'name': 'missing'}]}
        with self.assertRaisesRegex(ValueError, 'requested case/thread matrix'):
            score.validate_grid(manifest, [16], report())
        score.validate_grid({'cases': [{'name': 'test'}]}, [16], report())

    def test_corrupt_median_rejected(self):
        primary = report()
        primary['cases'][0]['results']['bald']['median_elapsed_seconds'] = .001
        with self.assertRaisesRegex(ValueError, 'recorded median'):
            self.summarize(primary)

    def test_current_direct_capture_input_hashes_and_unresolved_partial_capture(self):
        case = {'capture': {'final': {'inputs': {'object.o': 'one'}}},
                'library_search_path_sha256': {'library.a': 'two'}}
        self.assertEqual(applications.input_hashes(case), {'object.o': 'one', 'library.a': 'two'})
        case['capture']['partial'] = {'inputs': {}}
        with self.assertRaisesRegex(ValueError, 'direct capture'):
            applications.input_hashes(case)

    def test_compiler_proxy_keeps_argv_zero_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/'multicall'
            target.write_text('#!/bin/sh\nexit 0\n')
            target.chmod(0o755)
            proxy = Path(tmp)/'rustc'
            proxy.symlink_to(target)
            self.assertEqual(prepare.executable(proxy), str(proxy))


if __name__ == '__main__':
    unittest.main()
