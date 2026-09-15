// Runtime contract for freestanding generated modules, including memory64.
const fs = require('fs');
(async () => {
  const {instance} = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), {});
  const actual = instance.exports.result();
  if (Number(actual) !== Number(process.argv[3])) throw new Error(`result=${actual}; expected=${process.argv[3]}`);
  console.log(String(actual));
})().catch(error => { console.error(error); process.exit(1); });
