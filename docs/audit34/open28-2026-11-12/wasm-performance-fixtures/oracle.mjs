import fs from 'node:fs';
const path = process.argv[2];
const bytes = fs.readFileSync(path);
const module = await WebAssembly.compile(bytes);
const declared = WebAssembly.Module.exports(module).filter(e => e.kind === 'function').map(e => e.name).sort();
const wanted = Array.from({length: 1000}, (_, i) => `w${i.toString().padStart(4, '0')}`);
if (JSON.stringify(declared) !== JSON.stringify(wanted)) throw new Error('Expected exactly all1000 named strong function exports');
const instance = await WebAssembly.instantiate(module, {});
let sum = 0;
for (let i = 0; i < 1000; i++) {
  const actual = instance.exports[wanted[i]]();
  const expected = i * 17 + 3;
  if (actual !== expected) throw new Error(`${wanted[i]}: ${actual} != ${expected}`);
  sum += actual;
}
if (sum !== 8494500) throw new Error(`Bad aggregate ${sum}`);
console.log(JSON.stringify({status: 'passed', called_exported_functions: 1000, sum, actual_export_names: declared}));
