'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { binaries, commands, platforms, prepare, release } = require('./support.cjs');

function temporary(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bald-npm-release-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test('real npm packs all prepared packages from paths with spaces', t => {
  const root = path.join(temporary(t), 'release with spaces');
  const artifacts = path.join(root, 'artifacts');
  const input = path.join(root, 'packages');
  const output = path.join(root, 'tarballs');
  for (const [key, platform] of Object.entries(platforms)) {
    for (const command of commands) {
      const bin = path.join(artifacts, key, command, 'bin');
      fs.mkdirSync(bin, { recursive: true });
      for (const binary of binaries(command, key)) {
        fs.writeFileSync(path.join(bin, binary + (platform.os === 'win32' ? '.exe' : '')), 'fixture binary');
      }
    }
  }
  prepare({ version: '1.0.0', artifacts, output: input, selected: Object.keys(platforms) });
  release('pack', input, output);

  const entries = JSON.parse(fs.readFileSync(path.join(output, 'npm-release.json')));
  const expected = commands.flatMap(command =>
    Object.keys(platforms).map(key => `@bald-linker/${command}-${key}`))
    .concat(commands.map(command => `@bald-linker/${command}`));
  assert.deepEqual(entries.map(entry => entry.name), expected);
  for (const entry of entries) {
    assert.equal(entry.version, '1.0.0');
    const bytes = fs.readFileSync(path.join(output, entry.file));
    assert.equal(entry.integrity, `sha512-${createHash('sha512').update(bytes).digest('base64')}`);
  }
  assert.equal(fs.readdirSync(output).length, expected.length + 1);
});
