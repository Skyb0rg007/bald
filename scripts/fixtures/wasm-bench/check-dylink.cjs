// Fixed dynamic-module import contract, with no fallback function stubs.
const fs = require('fs');
(async () => {
  const env = {
    memory: new WebAssembly.Memory({initial: 256}),
    __indirect_function_table: new WebAssembly.Table({initial: 16, element: 'anyfunc'}),
    __memory_base: 1024, __table_base: 0,
    __stack_pointer: new WebAssembly.Global({value: 'i32', mutable: true}, 65536),
  };
  const {instance} = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), {env});
  instance.exports.__wasm_apply_data_relocs?.();
  instance.exports.__wasm_call_ctors?.();
  const actual = instance.exports.result();
  if (actual !== Number(process.argv[3])) throw new Error(`result=${actual}; expected=${process.argv[3]}`);
  console.log(actual);
})().catch(error => { console.error(error); process.exit(1); });
