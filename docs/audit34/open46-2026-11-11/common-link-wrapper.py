#!/usr/bin/env python3
"""GCC's outer driver is unmeasured; exec the linker parent under Callgrind."""
import json
import os
from pathlib import Path
import sys
binary = os.environ['BALD_COMMON_BINARY']
arguments = [binary, '--no-fork', '--threads=1', *sys.argv[1:]]
actual_link = '-o' in sys.argv[1:]
counter = os.environ.get('BALD_COMMON_COUNTER') if actual_link else None
if counter:
    arguments = [os.environ['BALD_COMMON_VALGRIND'], '--tool=callgrind', '--trace-children=no',
                 '--callgrind-out-file=' + counter, *arguments]
with Path(os.environ['BALD_COMMON_WRAPPER_LOG']).open('a') as stream:
    stream.write(json.dumps({'cwd': os.getcwd(), 'pid': os.getpid(), 'command': arguments, 'actual_link': actual_link,
                             'instrumented': bool(counter)}) + '\n')
os.execv(arguments[0], arguments)
