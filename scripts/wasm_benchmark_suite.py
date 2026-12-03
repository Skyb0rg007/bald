"""The fixed workload contract for the standard WebAssembly scorecard."""

CORE = (
    'core-startup', 'core-dense', 'core-relocatable', 'core-gc-heavy',
    'core-data-1mib', 'core-data-16mib', 'core-debug-full', 'core-debug-stripped',
    'core-compressed-relocations', 'core-function-pointers', 'core-archive-1pct',
    'core-thin-archive-1pct', 'core-archive-25pct', 'core-archive-100pct',
    'core-thin-archive-100pct', 'core-many-small', 'core-cpp-templates',
    'core-shared-memory', 'core-shared-library', 'core-memory64',
    'core-lto-full', 'core-lto-thin', 'core-rust-collections',
)
CAPTURED = (
    'dense', 'mostly-dead', 'many-small', 'debug-stripped',
    'data-segments', 'comdat-final', 'wasi-zlib', 'rust-pulldown-cmark',
    'archive-sparse', 'archive-dense', 'function-table',
    'constructors', 'tls-single-thread', 'shared-memory', 'rust-ripgrep',
)
# These historical captures remain usable in diagnostics. Standard campaigns
# use regenerated core fixtures with explicit feature metadata/debug checks.
SUPERSEDED_CAPTURED = {
    'tiny': 'core-startup',
    'data-1mib': 'core-data-1mib',
    'data-16mib': 'core-data-16mib',
    'rust-collections': 'core-rust-collections',
}
LARGE = ('large-code-below', 'large-code-above', 'large-code-archive',
         'large-code-partial', 'large-code-archive-tail')
APPLICATIONS = tuple(f'app-emscripten-{app}-{width}-native'
                     for app in ('json', 'lua', 'zlib') for width in (32, 64))
STANDARD = CORE + CAPTURED + LARGE + APPLICATIONS
SMOKE = ('core-startup', 'core-dense', 'core-archive-25pct',
         'core-debug-full', 'core-cpp-templates', 'core-relocatable')
THREADS = (1, 8, 16, 0)


def require_cases(cases, required=STANDARD, *, exact=False):
    names = [case['name'] for case in cases]
    if len(names) != len(set(names)):
        raise ValueError('duplicate workloads in benchmark corpus')
    missing = set(required) - set(names)
    if missing:
        raise ValueError('incomplete standard WebAssembly corpus; missing: '+', '.join(sorted(missing)))
    if exact and set(names) != set(required):
        raise ValueError('standard WebAssembly corpus contains undeclared workloads')


def campaign_scope(cases, threads, samples, confirmation_samples, rss_samples,
                   bootstraps, *, selected=False, smoke=False, preflight=False):
    if smoke:
        require_cases(cases, SMOKE)
        return 'ci-smoke'
    if not selected:
        require_cases(cases, exact=True)
    # A selection measures each case exactly as the full scorecard does; only
    # its aggregates cover fewer workloads.
    standard = 'standard-selection' if selected else 'standard'
    if set(threads) != set(THREADS):
        return 'diagnostic-preflight' if preflight else 'diagnostic'
    if preflight:
        return standard+'-preflight'
    if min(samples, confirmation_samples) < 12 or confirmation_samples < 24 or rss_samples < 3 or bootstraps < 4000:
        return 'diagnostic'
    return standard
