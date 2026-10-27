"""Versioned measurement metadata; frozen v1 workload and thresholds stay intact."""
import hashlib
import os
from pathlib import Path

PROTOCOL = 'forced-purge-work-v2'
REASON = ('Force eligible allocator purge work identically in both arms to remove '
          'wall-time purge scheduling. Original default-environment failures remain '
          'separate. This setup does not promise general default-production latency.')
FROZEN_MEASURER = Path('/workspace/all-open-measurement/scripts/measure-correctness-parser-controls.py')
FROZEN_PARTITION = Path('/workspace/all-open-evidence/run-final-performance-partition.py')
WRAPPER = Path(__file__).with_name('measure-correctness-parser-controls-v2.py')


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def allocator_environment(environment):
    return {key: value for key, value in environment.items() if key.upper().startswith('MIMALLOC_')}


def apply_policy(environment):
    before = allocator_environment(environment)
    unexpected = {key: value for key, value in before.items() if key != 'MIMALLOC_PURGE_DELAY'}
    if unexpected:
        raise ValueError('V2 requires default allocator options except its explicit purge delay: ' + repr(unexpected))
    environment['MIMALLOC_PURGE_DELAY'] = '0'
    return before


def policy_record(inherited=None):
    return {
        'id': PROTOCOL,
        'allocator_environment': {'MIMALLOC_PURGE_DELAY': '0'},
        'other_allocator_environment': {},
        'inherited_allocator_environment': inherited if inherited is not None else allocator_environment(os.environ),
        'reason': REASON,
        'applicability': {'bald': 'embedded mimalloc; forces eligible purge work',
                          'bald-elf': 'no embedded mimalloc; option is neutral'},
        'frozen_v1_measurer': str(FROZEN_MEASURER),
        'frozen_v1_measurer_sha256': digest(FROZEN_MEASURER),
        'wrapper_sha256': digest(WRAPPER),
        'common_protocol_sha256': digest(Path(__file__)),
        'workload_rng_thresholds_changed': False,
    }


def validate_policy(record, expected):
    if not isinstance(record, dict):
        raise ValueError('V2 measurement policy is missing')
    for key in ['id', 'allocator_environment', 'other_allocator_environment', 'reason',
                'applicability', 'frozen_v1_measurer', 'frozen_v1_measurer_sha256',
                'wrapper_sha256', 'common_protocol_sha256', 'workload_rng_thresholds_changed']:
        if record.get(key) != expected[key]:
            raise ValueError('V2 measurement policy differs or is absent: ' + key)
    inherited = record.get('inherited_allocator_environment')
    if not isinstance(inherited, dict) or set(inherited) - {'MIMALLOC_PURGE_DELAY'}:
        raise ValueError('Unrecorded/extra allocator policy in inherited environment')

