'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { binaries, commands, platforms, prepare, release, releaseWithEnv } = require('./support.cjs');

function temporary(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bald-npm-release-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test('real npm packs all prepared packages from paths with spaces', t => {
  const root = path.join(temporary(t), 'release with spaces');
  const artifacts = path.join(root, 'artifacts');
  for (const [key, platform] of Object.entries(platforms)) {
    for (const command of commands) {
      const bin = path.join(artifacts, key, command, 'bin');
      fs.mkdirSync(bin, { recursive: true });
      for (const binary of binaries(command, key)) {
        fs.writeFileSync(path.join(bin, binary + (platform.os === 'win32' ? '.exe' : '')), 'fixture binary');
      }
    }
  }
  for (const [label, frontends] of [['all', commands], ['subset', ['bald', 'bald-elf']]]) {
    const input = path.join(root, `packages-${label}`);
    const output = path.join(root, `tarballs-${label}`);
    const versions = label === 'all'
      ? Object.fromEntries(commands.map(command => [command, '1.0.0']))
      : { bald: '1.0.2', 'bald-elf': '2.0.0' };
    if (label === 'all') {
      prepare({ version: '1.0.0', artifacts, output: input, selected: Object.keys(platforms), frontends });
    } else {
      release('prepare', '--versions', JSON.stringify(versions), '--artifacts', artifacts, '--output', input,
        ...Object.keys(platforms).flatMap(key => ['--platform', key]));
    }
    const env = { ...process.env, NPM_RELEASE_PACKAGES: label === 'all' ? '' : 'bald-elf, bald' };
    releaseWithEnv(env, 'pack', input, output);

    const entries = JSON.parse(fs.readFileSync(path.join(output, 'npm-release.json')));
    const expected = frontends.flatMap(command =>
      Object.keys(platforms).map(key => `@bald-linker/${command}-${key}`))
      .concat(frontends.map(command => `@bald-linker/${command}`));
    assert.deepEqual(entries.map(entry => entry.name), expected);
    const packageVersions = frontends.flatMap(command => Object.keys(platforms).map(() => versions[command]))
      .concat(frontends.map(command => versions[command]));
    assert.deepEqual(entries.map(entry => entry.version), packageVersions);
    for (const command of frontends) {
      for (const [key, platform] of Object.entries(platforms)) {
        const asset = `${command}-${platform.target}-v${versions[command]}.tgz`;
        const entry = entries.find(entry => entry.name === `@bald-linker/${command}-${key}`);
        assert.equal(entry.file, asset);
        const members = execFileSync('tar', ['-tzf', path.join(output, asset)], { encoding: 'utf8' }).split(/\r?\n/);
        for (const binary of binaries(command, key)) {
          assert.ok(members.includes(`package/bin/${binary}${platform.os === 'win32' ? '.exe' : ''}`));
        }
      }
      const installer = JSON.parse(fs.readFileSync(path.join(input, command, 'package.json')));
      assert.deepEqual(installer.optionalDependencies, Object.fromEntries(Object.keys(platforms)
        .map(key => [`@bald-linker/${command}-${key}`, versions[command]])));
    }
    for (const entry of entries) {
      const bytes = fs.readFileSync(path.join(output, entry.file));
      assert.equal(entry.integrity, `sha512-${createHash('sha512').update(bytes).digest('base64')}`);
    }
    assert.equal(fs.readdirSync(output).length, expected.length + 1);
  }
});
