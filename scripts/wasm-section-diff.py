#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Compare section payload sizes and retained function names in valid Wasm files."""
import argparse
import json
from pathlib import Path
class Reader:
    def __init__(self, data): self.data, self.pos = data, 0
    def uint(self):
        value = shift = 0
        while True:
            byte = self.data[self.pos]; self.pos += 1
            value |= (byte & 127) << shift
            if byte < 128: return value
            shift += 7
            if shift > 35: raise ValueError('oversized section integer')
    def blob(self):
        size = self.uint(); end = self.pos+size
        if end > len(self.data): raise ValueError('truncated section')
        value = self.data[self.pos:end]; self.pos = end
        return value
    def sections(self):
        while self.pos < len(self.data):
            kind = self.uint(); yield kind, self.blob()
def inspect(path):
    data = path.read_bytes()
    if data[:8] != b'\0asm\1\0\0\0': raise ValueError('not a core Wasm module')
    sizes, names = {}, {}
    for kind, body in Reader(data[8:]).sections():
        key = str(kind)
        r = Reader(body)
        if kind == 0:
            custom = r.blob().decode(); key = 'custom:'+custom
            if custom == 'name':
                for sub, payload in Reader(body[r.pos:]).sections():
                    if sub == 1:
                        entries = Reader(payload)
                        for _ in range(entries.uint()):
                            index = entries.uint(); names[index] = entries.blob().decode()
        sizes[key] = sizes.get(key, 0)+len(body)
    return {'bytes': len(data), 'sections': sizes, 'function_names': names}
if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('before',type=Path);p.add_argument('after',type=Path)
    a=p.parse_args();before,after=inspect(a.before),inspect(a.after)
    print(json.dumps({'before': {k:v for k,v in before.items() if k!='function_names'},
                      'after': {k:v for k,v in after.items() if k!='function_names'},
                      'extra_functions': sorted(set(after['function_names'].values())-set(before['function_names'].values())),
                      'missing_functions': sorted(set(before['function_names'].values())-set(after['function_names'].values()))}, indent=2))
