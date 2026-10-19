#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check LTO configuration reaches both stages of the compiler test driver."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class PartialDriver(unittest.TestCase):
    def test_backend_jobs_and_codegen_options_reach_both_links(self):
        for joined in (False, True):
            with self.subTest(joined=joined), tempfile.TemporaryDirectory(prefix='partial driver ') as temporary:
                root = Path(temporary)
                log = root/'calls.jsonl'
                linker = root/'linker'
                linker.write_text('#!'+sys.executable+'\nimport json, os, pathlib, sys\n'
                                  'a=sys.argv[1:]\n'
                                  'with open(os.environ["CALL_LOG"],"a") as f: f.write(json.dumps(a)+"\\n")\n'
                                  'pathlib.Path(a[a.index("-o")+1]).write_bytes(b"object")\n')
                linker.chmod(0o755)
                obj = root/'input.o'; obj.write_bytes(b'object')
                backend = root/'LLVM backend'
                options = ([f'--lto-backend={backend}', '--thinlto-jobs=2'] if joined else
                           ['--lto-backend', str(backend), '--thinlto-jobs', '2'])
                options.append('--verbose')
                codegen = ['-mllvm', '-wasm-enable-sjlj', '-mllvm', '-wasm-use-legacy-eh=false', '-mllvm', '-exception-model=wasm']
                subprocess.run([sys.executable, str(Path(__file__).with_name('wasm-partial-driver.py')),
                                *options, *codegen, str(obj), '-o', str(root/'out.wasm')], check=True,
                               env={**os.environ, 'BALD_REAL_LINKER': str(linker), 'CALL_LOG': str(log)})
                calls = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(len(calls), 2)
                self.assertIn('-r', calls[0]); self.assertNotIn('-r', calls[1])
                self.assertIn(str(obj), calls[0]); self.assertNotIn(str(obj), calls[1])
                for call in calls:
                    for token in options + codegen: self.assertIn(token, call)
                    index = call.index('-mllvm')
                    self.assertEqual(call[index:index+len(codegen)], codegen)


if __name__ == '__main__': unittest.main()
