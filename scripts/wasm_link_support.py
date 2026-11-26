"""Raw Wasm object fixture shared by the Wasm link regression scripts.

Importing this loads test-wasm-link-regressions.py, which takes bald-wasm's
path from ``sys.argv[1]``.
"""
from script_support import load_script

f = load_script('test-wasm-link-regressions.py', 'link_fixtures')
u, name, vec, section = f.u, f.name, f.vec, f.section


class LinkingAudit(f.LinkingRegressions):
    def symbols(self, path, symbols):
        parts = self.parts(path)
        rewritten = []
        for kind, payload in parts:
            if kind == 0 and payload.startswith(name('linking')):
                pos = len(name('linking')) + 1
                metadata = payload[:pos]
                while pos < len(payload):
                    tag = payload[pos]
                    size, start = self.read_u(payload, pos + 1)
                    metadata += section(tag, vec(symbols) if tag == 8 else payload[start:start + size])
                    pos = start + size
                payload = metadata
            rewritten.append((kind, payload))
        self.write(path, rewritten)

    def custom(self, path, label):
        return b''.join(payload[len(name(label)):] for kind, payload in self.parts(path)
                        if kind == 0 and payload.startswith(name(label)))

    def comdat(self, label, payload, group):
        obj = self.object(label, custom=[('metadata', payload)])
        parts = self.parts(obj)
        index = next(i for i, (k, p) in enumerate(parts)
                     if k == 0 and p.startswith(name('metadata')))
        group = section(7, vec([name(group) + b'\0' + vec([b'\5' + u(index)])]))
        self.write(obj, [(k, p + group if k == 0 and p.startswith(name('linking')) else p)
                         for k, p in parts])
        return obj
