// The checker runs this in a disposable directory; only that directory is exposed.
const fs = require('fs');
const {WASI} = require('wasi');
const wasi = new WASI({version: 'preview1', args: ['application', ...process.argv.slice(3)],
  env: {}, preopens: {'.': process.cwd()}, returnOnExit: true});
const module_ = new WebAssembly.Module(fs.readFileSync(process.argv[2]));
process.exitCode = wasi.start(new WebAssembly.Instance(module_, {wasi_snapshot_preview1: wasi.wasiImport}));
