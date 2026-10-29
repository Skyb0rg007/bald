'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { plan, pack, publish, validatePackages } = require('../release.cjs');
const { collectLicenses } = require('../build-native.cjs');
const { commands, platforms } = require('../platforms.cjs');
const { prepare } = require('../prepare.cjs');

function temporary(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bald-npm-release-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function releaseFixture(t, version = '1.0.0') {
  const root = temporary(t);
  for (const command of commands) {
    fs.mkdirSync(path.join(root, 'crates', command), { recursive: true });
    fs.writeFileSync(path.join(root, 'crates', command, 'Cargo.toml'), `[package]\nversion = "${version}"\n`);
  }
  return root;
}

function inventory(t) {
  const directory = temporary(t);
  const names = commands.flatMap(command => Object.keys(platforms).map(key => `${command}-${key}`)).concat(commands);
  const entries = names.map(name => {
    const file = `${name}.tgz`;
    const bytes = Buffer.from(name);
    fs.writeFileSync(path.join(directory, file), bytes);
    return { name: `@bald-linker/${name}`, version: '1.0.0', file, integrity: `sha512-${createHash('sha512').update(bytes).digest('base64')}` };
  });
  fs.writeFileSync(path.join(directory, 'npm-release.json'), JSON.stringify(entries));
  return { directory, entries };
}

test('release plans validate exact tags, published state, prereleases and frontend versions', t => {
  const root = releaseFixture(t);
  const release = { tagName: 'v1.0.0', isDraft: false, isPrerelease: false };
  assert.deepEqual(plan('v1.0.0', release, root), { version: '1.0.0', npm_tag: 'latest' });
  assert.throws(() => plan('v1.0.0', { ...release, isDraft: true }, root), /published/);
  assert.throws(() => plan('v1.0.0', { ...release, tagName: 'other' }, root), /exact tag/);
  assert.throws(() => plan('v1.0.0', { ...release, isPrerelease: true }, root), /prerelease status/);
  for (const tag of ['main', 'v01.0.0', 'v1.0.0+build', 'v1.0.0-01', 'v1.0.0\ninjected=x', 'v1.0.0\n']) {
    assert.throws(() => plan(tag, release, root), /SemVer/);
  }
  fs.writeFileSync(path.join(root, 'crates/bald-pe/Cargo.toml'), 'version = "0.9.0"');
  assert.throws(() => plan('v1.0.0', release, root), /bald-pe Cargo version/);
  const preview = releaseFixture(t, '1.0.0-rc.1');
  assert.deepEqual(plan('1.0.0-rc.1', { ...release, tagName: '1.0.0-rc.1', isPrerelease: true }, preview), { version: '1.0.0-rc.1', npm_tag: 'next' });
});

test('release packing records integrity and payload-first order for all 40 packages', t => {
  const root = temporary(t);
  const input = path.join(root, 'packages');
  const output = path.join(root, 'tarballs');
  const directories = commands.flatMap(command => Object.keys(platforms).map(key => `${command}-${key}`)).concat(commands);
  for (const directory of directories) {
    fs.mkdirSync(path.join(input, directory), { recursive: true });
    fs.writeFileSync(path.join(input, directory, 'package.json'), JSON.stringify({ name: `@bald-linker/${directory}`, version: '1.0.0' }));
  }
  const entries = pack(input, output, (program, args, options) => {
    assert.equal(program, 'npm');
    assert.ok(args.includes('--ignore-scripts'));
    const filename = path.basename(options.cwd) + '.tgz';
    fs.writeFileSync(path.join(output, filename), filename);
    return JSON.stringify([{ filename }]);
  });
  assert.equal(entries.length, 40);
  assert.deepEqual(entries.slice(-5).map(entry => entry.name), commands.map(command => `@bald-linker/${command}`));
  validatePackages(entries, output, '@bald-linker', '1.0.0');
});

test('real npm packs all 40 prepared packages from paths with spaces', t => {
  const root = path.join(temporary(t), 'release with spaces');
  const artifacts = path.join(root, 'artifacts');
  const input = path.join(root, 'packages');
  const output = path.join(root, 'tarballs');
  const { packages } = require('../platforms.cjs');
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
  const entries = pack(input, output);
  validatePackages(entries, output, '@bald-linker', '1.0.0');
  assert.equal(entries.length, 40);
  assert.equal(fs.readdirSync(output).length, 41);
});

test('publishing skips identical versions and publishes every payload before launchers', t => {
  const { directory, entries } = inventory(t);
  const published = [];
  publish(directory, '@bald-linker', '1.0.0', 'latest', (program, args) => {
    assert.equal(program, 'npm');
    if (args[0] === 'view') {
      if (args[1] === entries[0].name + '@1.0.0') return JSON.stringify(entries[0].integrity);
      throw new Error('npm error code E404');
    }
    assert.equal(args[0], 'publish');
    assert.ok(args.includes('--ignore-scripts'));
    published.push(path.basename(args[1]));
  });
  assert.deepEqual(published, entries.slice(1).map(entry => entry.file));
  assert.throws(() => publish(directory, '@bald-linker', '1.0.0', 'next'), /Stable releases/);
});

test('publishing stops on registry errors or different existing contents', t => {
  const { directory } = inventory(t);
  assert.throws(() => publish(directory, '@bald-linker', '1.0.0', 'latest', () => { throw new Error('E401 unauthorized'); }), /E401/);
  assert.throws(() => publish(directory, '@bald-linker', '1.0.0', 'latest', () => JSON.stringify('sha512-different')), /different contents/);
});

test('publishing validates the complete inventory and tarball bytes before contacting npm', t => {
  const { directory, entries } = inventory(t);
  assert.throws(() => validatePackages(entries.slice(1), directory, '@bald-linker', '1.0.0'), /inventory/);
  assert.throws(() => validatePackages([...entries].reverse(), directory, '@bald-linker', '1.0.0'), /inventory/);
  assert.throws(() => validatePackages(entries.map(entry => ({ ...entry, version: '0.0.0' })), directory, '@bald-linker', '1.0.0'), /Invalid release entry/);
  fs.appendFileSync(path.join(directory, entries[0].file), 'tampered');
  assert.throws(() => publish(directory, '@bald-linker', '1.0.0', 'latest', () => assert.fail('must not contact npm')), /integrity mismatch/);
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
