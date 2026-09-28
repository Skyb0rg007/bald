"""Current routing record contract and campaign identity."""
from pathlib import Path

SCHEMA = "bald.workload-shape"
MEASUREMENT = {'wall_scope': 'main-entry-through-output-completion-and-plugin-cleanup',
 'cpu_scope': 'link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot',
 'minor_fault_scope': 'link-process-and-reaped-descendants-plus-prefork-coordinator-through-prefork-snapshot',
 'excluded_work': ['route-observation-probes',
                   'route-record-serialization',
                   'success-notification',
                   'post-notify-teardown'],
 'excluded_resources': ['fork-coordinator-after-prefork-snapshot', 'unreaped-descendants']}


def validate(record: dict, source: Path) -> None:
    if record.get('schema') != SCHEMA:
        raise ValueError(f'{source}: expected {SCHEMA!r}')
    route = record.get('route', {})
    if not isinstance(route.get('workers'), int) or route['workers'] <= 0:
        raise ValueError(f'{source}: missing positive route.workers')
    if 'intermediate_workers' not in route or 'refinement_phase' not in route:
        raise ValueError(f'{source}: route lacks refinement fields')
    intermediate = route['intermediate_workers']
    phase = route['refinement_phase']
    if intermediate is not None and (not isinstance(intermediate, int) or intermediate <= 0):
        raise ValueError(f'{source}: route.intermediate_workers must be null or positive')
    if phase not in (None, 'expanded'):
        raise ValueError(f'{source}: invalid route.refinement_phase {phase!r}')
    if (intermediate is None) != (phase is None):
        raise ValueError(f'{source}: intermediate workers and refinement phase must agree')
    if record.get('measurement', {}) != MEASUREMENT:
        raise ValueError(f'{source}: has invalid measurement scope')
    if any('child_cpu_ns' not in sample or 'child_minor_faults' not in sample
           for sample in record.get('phases', [])):
        raise ValueError(f'{source}: lacks child resource counters')
