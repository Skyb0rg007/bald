#!/usr/bin/env python3
"""Run untouched v1 measurements with explicit, reported forced-purge policy."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys

from correctness_perf_protocol_v2 import FROZEN_MEASURER, apply_policy, policy_record


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--out', type=Path)
    known, _ = parser.parse_known_args()
    inherited = apply_policy(os.environ)
    metadata = policy_record(inherited)
    sys.path.insert(0, str(FROZEN_MEASURER.parent))
    spec = importlib.util.spec_from_file_location('frozen_correctness_measurer_v1', FROZEN_MEASURER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        module.main()
    finally:
        if known.out is not None:
            path = known.out.resolve() / 'report.json'
            if path.exists():
                report = json.loads(path.read_text())
                report['measurement_protocol'] = metadata
                path.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
