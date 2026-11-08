"""Select a capable fixture producer without changing native LTO toolchains."""
import os
from pathlib import Path
import re
import subprocess


def clang_for(minimum_major, feature):
    """Honor CLANG, otherwise find a Clang new enough for this fixture ABI."""
    explicit = os.environ.get('CLANG')
    candidates = [explicit] if explicit else ['clang']
    if not explicit:
        for variable, suffix in [('BALD_TEST_NEWER_LLVM', 'bin/clang'),
                                 ('BALD_TEST_LLVM22_BIN', 'clang')]:
            if os.environ.get(variable):
                candidates.append(str(Path(os.environ[variable]) / suffix))
        candidates.extend(f'clang-{major}' for major in range(30, minimum_major - 1, -1))
    found = []
    for compiler in dict.fromkeys(candidates):
        try:
            version = subprocess.run([compiler, '--version'], capture_output=True,
                                     text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            continue
        match = re.search(r'clang version (\d+)\.', version.stdout)
        if version.returncode == 0 and match:
            major = int(match.group(1))
            if major >= minimum_major:
                return compiler
            found.append(f'{compiler} reports Clang {major}')
    detail = '; '.join(found) or 'no usable Clang found'
    raise RuntimeError(f'{feature} requires Clang {minimum_major} or newer; {detail}. '
                       'Set CLANG to a compatible compiler or install a versioned clang-N.')
