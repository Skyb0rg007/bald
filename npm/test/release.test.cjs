'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { collectLicenses } = require('../build-native.cjs');
const { commands, packages, platforms } = require('../platforms.cjs');
const { prepare } = require('../prepare.cjs');

function temporary(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bald-npm-release-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test('real npm packs all 40 prepared packages from paths with spaces', t => {
  const root = path.join(temporary(t), 'release with spaces');
  const artifacts = path.join(root, 'artifacts');
  const input = path.join(root, 'packages');
  const output = path.join(root, 'tarballs');
  for (const [key, platform] of Object.entries(platforms)) {
    for (const command of commands) {
      const bin = path.join(artifacts, key, command, 'bin');
      fs.mkdirSync(bin, { recursive: true });
      for (const binary of packages[command]) {
        fs.writeFileSync(path.join(bin, binary + (platform.os === 'win32' ? '.exe' : '')), 'fixture binary');
      }
    }
  }
  prepare({ version: '1.0.0', artifacts, output: input, selected: Object.keys(platforms) });
  const result = spawnSync('cargo', [
    'run', '--locked', '-q', '-p', 'bald-npm-release', '--', 'pack', input, output,
  ], { cwd: path.join(__dirname, '../..'), encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);

  const entries = JSON.parse(fs.readFileSync(path.join(output, 'npm-release.json')));
  const expected = commands.flatMap(command =>
    Object.keys(platforms).map(key => `@bald-linker/${command}-${key}`)).concat(commands);
  assert.deepEqual(entries.map(entry => entry.name), expected);
  for (const entry of entries) {
    assert.equal(entry.version, '1.0.0');
    const bytes = fs.readFileSync(path.join(output, entry.file));
    assert.equal(entry.integrity, `sha512-${createHash('sha512').update(bytes).digest('base64')}`);
  }
  assert.equal(fs.readdirSync(output).length, 41);
});

test('dependency notices include production and build dependencies, excluding dev-only dependencies', t => {
  const root = temporary(t);
  const dependencies = ['normal', 'build', 'dev'];
  for (const name of dependencies) {
    fs.mkdirSync(path.join(root, name));
    fs.writeFileSync(path.join(root, name, name === 'build' ? 'MIT-LICENSE' : 'LICENSE-MIT'), name + ' license');
  }
  const metadata = {
    packages: [{ id: 'root', name: 'bald' }, ...dependencies.map(name => ({ id: name, name, version: '1.0.0', manifest_path: path.join(root, name, 'Cargo.toml'), license: 'MIT' }))],
    workspace_members: ['root'],
    resolve: { nodes: [
      { id: 'root', deps: dependencies.map(name => ({ pkg: name, dep_kinds: [{ kind: name === 'normal' ? null : name }] })) },
      ...dependencies.map(name => ({ id: name, deps: [] })),
    ] },
  };
  const output = path.join(root, 'notices');
  collectLicenses(metadata, output);
  assert.equal(fs.readFileSync(path.join(output, 'normal-1.0.0/LICENSE-MIT'), 'utf8'), 'normal license');
  assert.equal(fs.readFileSync(path.join(output, 'build-1.0.0/MIT-LICENSE'), 'utf8'), 'build license');
  assert.ok(!fs.existsSync(path.join(output, 'dev-1.0.0')));
});
