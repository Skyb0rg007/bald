'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');
const { prepare } = require('../prepare.cjs');
const { platformKey } = require('../launcher.cjs');
const { packages, commands, platforms } = require('../platforms.cjs');

function fixture(t, selected = Object.keys(platforms), frontends = commands) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bald-npm-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const artifacts = path.join(root, 'artifacts');
  const output = path.join(root, 'packages');
  for (const key of selected) {
    for (const frontend of frontends) {
      const bin = path.join(artifacts, key, frontend, 'bin');
      fs.mkdirSync(bin, { recursive: true });
      for (const command of packages[frontend]) {
        const file = command + (platforms[key].os === 'win32' ? '.exe' : '');
        // Fixtures exercise packaging and argument/stdio behavior, not native linking.
        fs.writeFileSync(path.join(bin, file), '#!/usr/bin/env node\nconsole.log(JSON.stringify(process.argv.slice(2)));\nconsole.error("fixture stderr");\nprocess.exit(Number(process.env.BALD_NPM_TEST_EXIT || 0));\n');
      }
    }
  }
  return { root, artifacts, output, selected, frontends, version: '1.0.0-test.1' };
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', ...options });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout;
}

test('host selection distinguishes glibc and musl and rejects unsupported architectures', () => {
  assert.equal(platformKey('linux', 'x64', { header: { glibcVersionRuntime: '2.39' } }), 'linux-x64-gnu');
  assert.equal(platformKey('linux', 'arm64', { header: { glibcVersionRuntime: '2.39' } }), 'linux-arm64-gnu');
  assert.equal(platformKey('darwin', 'x64'), 'darwin-x64');
  assert.equal(platformKey('win32', 'x64'), 'win32-x64');
  assert.equal(platformKey('linux', 'x64', { header: {} }), 'linux-x64-musl');
  assert.equal(platformKey('linux', 'arm64', { header: {} }), 'linux-arm64-musl');
  assert.throws(() => platformKey('linux', 'ia32', { header: {} }), /Unsupported/);
  assert.throws(() => platformKey('freebsd', 'x64'), /Unsupported/);
  assert.throws(() => platformKey('win32', 'arm64'), /Unsupported/);
});

test('stages exact platform dependencies, Windows executables, libraries and notices', t => {
  const input = fixture(t);
  const source = path.join(input.artifacts, 'linux-x64-gnu/bald-pe');
  fs.mkdirSync(path.join(source, 'lib/bald'), { recursive: true });
  fs.writeFileSync(path.join(source, 'lib/bald/helper.so'), 'helper');
  fs.writeFileSync(path.join(source, 'bin/runtime.dll'), 'runtime');
  fs.writeFileSync(path.join(source, 'NOTICE'), 'third-party notices');
  prepare(input);
  for (const frontend of commands) {
    const manifest = JSON.parse(fs.readFileSync(path.join(input.output, frontend, 'package.json')));
    assert.deepEqual(Object.keys(manifest.bin), [frontend]);
    assert.equal(manifest.scripts, undefined);
    assert.deepEqual(manifest.optionalDependencies, Object.fromEntries(input.selected.map(key => [`@bald-linker/${frontend}-${key}`, input.version])));
    for (const key of input.selected) {
      const bin = path.join(input.output, `${frontend}-${key}`, 'bin');
      const expected = packages[frontend].map(command => command + (platforms[key].os === 'win32' ? '.exe' : ''));
      if (frontend === 'bald-pe' && key === 'linux-x64-gnu') expected.push('runtime.dll');
      assert.deepEqual(fs.readdirSync(bin).sort(), expected.sort());
      const payload = JSON.parse(fs.readFileSync(path.join(input.output, `${frontend}-${key}`, 'package.json')));
      if (key.startsWith('linux-')) {
        assert.deepEqual(payload.libc, [key.endsWith('-musl') ? 'musl' : 'glibc']);
      }
    }
  }
  assert.equal(fs.readFileSync(path.join(input.output, 'bald-pe-linux-x64-gnu/lib/bald/helper.so'), 'utf8'), 'helper');
  assert.equal(fs.readFileSync(path.join(input.output, 'bald-pe-linux-x64-gnu/NOTICE'), 'utf8'), 'third-party notices');
  assert.ok(!fs.existsSync(path.join(input.output, 'bald-elf-linux-x64-gnu/lib')));
  const linux = JSON.parse(fs.readFileSync(path.join(input.output, 'bald-linux-x64-gnu/package.json')));
  assert.deepEqual(linux.libc, ['glibc']);
  assert.deepEqual(linux.cpu, ['x64']);
  assert.throws(() => prepare(input), /already exists/);
});

test('Linux launchers resolve musl payloads for every frontend', { skip: process.platform !== 'linux' }, t => {
  const key = `linux-${process.arch}-musl`;
  const input = fixture(t, [key]);
  prepare(input);
  for (const command of commands) {
    const wrapper = path.join(input.output, command);
    const modules = path.join(wrapper, 'node_modules/@bald-linker');
    fs.mkdirSync(modules, { recursive: true });
    fs.cpSync(path.join(input.output, `${command}-${key}`), path.join(modules, `${command}-${key}`), { recursive: true });
    const script = `process.report.getReport = () => ({header: {}}); process.argv = [process.execPath, 'launcher', ...process.argv.slice(1)]; require(${JSON.stringify(path.join(wrapper, 'launcher.cjs'))}).run(${JSON.stringify(command)});`;
    assert.deepEqual(JSON.parse(run(process.execPath, ['-e', script, '--', 'musl argument'])), ['musl argument']);
  }
});

test('rejects invalid releases and incomplete inputs before writing output', t => {
  const input = fixture(t, ['linux-x64-gnu']);
  for (const version of ['v1.0.0', '../bad', '01.0.0', '1.0.0-01', '1.0.0+build', '1.0.0\n', ' 1.0.0', undefined]) {
    assert.throws(() => prepare({ ...input, version }), /SemVer/);
  }
  for (const scope of ['@../bad', '@bald-linker\n', '@' + 'a'.repeat(214), null]) {
    assert.throws(() => prepare({ ...input, scope }), /Scope/);
  }
  assert.throws(() => prepare({ ...input, selected: ['unknown'] }), /Unknown platform/);
  assert.throws(() => prepare({ ...input, selected: [] }), /at least one/);
  assert.throws(() => prepare({ ...input, frontends: ['unknown'] }), /Unknown package/);
  assert.throws(() => prepare({ ...input, frontends: [] }), /at least one/);
  fs.unlinkSync(path.join(input.artifacts, 'linux-x64-gnu/bald-wasm/bin/bald-wasm-lto'));
  assert.throws(() => prepare(input), /ENOENT/);
  assert.ok(!fs.existsSync(input.output));
});

test('a standalone native release needs only its own binary and accepts a custom scope', t => {
  const input = fixture(t, ['linux-x64-gnu'], ['bald-elf']);
  run(process.execPath, [path.join(__dirname, '../prepare.cjs'),
    '--version', input.version, '--scope', '@example', '--artifacts', input.artifacts,
    '--output', input.output, '--platform', 'linux-x64-gnu', '--package', 'bald-elf']);
  assert.deepEqual(fs.readdirSync(input.output).sort(), ['bald-elf', 'bald-elf-linux-x64-gnu']);
  const manifest = JSON.parse(fs.readFileSync(path.join(input.output, 'bald-elf/package.json')));
  assert.equal(manifest.name, '@example/bald-elf');
  assert.deepEqual(manifest.optionalDependencies, { '@example/bald-elf-linux-x64-gnu': input.version });
});

test('rejects an unrelated linker in a frontend artifact tree', t => {
  const input = fixture(t, ['linux-x64-gnu'], ['bald-pe']);
  fs.writeFileSync(path.join(input.artifacts, 'linux-x64-gnu/bald-pe/bin/bald'), 'unrelated binary');
  assert.throws(() => prepare(input), /Unexpected linker bald/);
  assert.ok(!fs.existsSync(input.output));
});

test('packed tarballs install offline without scripts and forward every command', { skip: process.platform === 'win32' }, t => {
  const key = platformKey();
  const input = fixture(t, [key]);
  prepare(input);
  const wrapper = path.join(input.output, 'bald');
  const missing = spawnSync(process.execPath, [path.join(wrapper, 'bin/bald.cjs')], { encoding: 'utf8' });
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /optional dependencies enabled/);
  for (const command of commands) {
    const tarballs = [`${command}-${key}`, command].map(dir => {
      const packed = JSON.parse(run('npm', ['pack', '--json', '--ignore-scripts', '--offline'], {
        cwd: path.join(input.output, dir),
      }))[0];
      const files = packed.files.map(file => file.path);
      assert.ok(files.includes('LICENSE'));
      assert.ok(files.includes('README.md'));
      assert.ok(!files.some(file => file.startsWith('test/')));
      if (dir === `${command}-${key}`) {
        assert.deepEqual(files.filter(file => file.startsWith('bin/')).sort(), packages[command].map(binary => `bin/${binary}`).sort());
      }
      return path.join(input.output, dir, packed.filename);
    });
    const consumer = path.join(input.root, `consumer ${command} with spaces`);
    fs.mkdirSync(consumer);
    fs.writeFileSync(path.join(consumer, 'package.json'), '{"private":true}');
    run('npm', ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', ...tarballs], { cwd: consumer });
    const args = ['--version', 'argument with spaces', '$(literal)', '--flag=a&b'];
    const executable = path.join(consumer, 'node_modules/.bin', command);
    assert.deepEqual(JSON.parse(run(executable, args)), args);
    const failed = spawnSync(executable, [], {
      encoding: 'utf8', env: { ...process.env, BALD_NPM_TEST_EXIT: '37' },
    });
    assert.equal(failed.status, 37);
    assert.match(failed.stderr, /fixture stderr/);
    assert.deepEqual(fs.readdirSync(path.join(consumer, 'node_modules/@bald-linker')).sort(), [command, `${command}-${key}`].sort());
    assert.deepEqual(fs.readdirSync(path.join(consumer, 'node_modules/.bin')), [command]);
    const installed = path.join(consumer, 'node_modules/@bald-linker', `${command}-${key}`, 'package.json');
    const manifest = JSON.parse(fs.readFileSync(installed));
    fs.writeFileSync(installed, JSON.stringify({ ...manifest, version: '0.0.0' }));
    const mismatch = spawnSync(executable, [], { encoding: 'utf8' });
    assert.equal(mismatch.status, 1);
    assert.match(mismatch.stderr, /found 0.0.0/);
  }
});
