// Check the structural property that distinguishes this workload before timing.
const fs = require('fs');
const assert = require('assert/strict');
function uint(bytes, cursor) {
  let value = 0, shift = 0;
  for (;;) {
    if (cursor.pos >= bytes.length || shift > 28) throw new Error('invalid u32 LEB');
    const byte = bytes[cursor.pos++];
    value += (byte & 127) * 2 ** shift;
    if (byte < 128) return value;
    shift += 7;
  }
}
function inspect(bytes) {
  assert.deepEqual(bytes.subarray(0, 8), Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]));
  const cursor = {pos: 8}, sections = new Map();
  while (cursor.pos < bytes.length) {
    const kind = bytes[cursor.pos++], size = uint(bytes, cursor);
    if (cursor.pos + size > bytes.length) throw new Error('truncated section');
    if (kind !== 0) sections.set(kind, bytes.subarray(cursor.pos, cursor.pos + size));
    cursor.pos += size;
  }
  return sections;
}
if (require.main === module) {
  const sections = inspect(fs.readFileSync(process.argv[2]));
  const property = process.argv[3], expected = Number(process.argv[4]);
  if (property === 'code-below') assert(sections.get(10).length < expected);
  else if (property === 'code-above') assert(sections.get(10).length > expected);
  else if (property === 'data-segments') assert.equal(uint(sections.get(11), {pos: 0}), expected);
  else throw new Error('unknown workload property: ' + property);
  console.log(property + '=ok');
}
module.exports = {inspect};
