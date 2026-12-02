'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');
const { platformKey } = require('../install.cjs');
const { binaries, commands, platforms, prepare, release } = require('./support.cjs');

function fixture(t, selected = Object.keys(platforms), frontends = commands) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bald-npm-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const artifacts = path.join(root, 'artifacts');
  const output = path.join(root, 'packages');
  for (const key of selected) {
    for (const frontend of frontends) {
      const bin = path.join(artifacts, key, frontend, 'bin');
      fs.mkdirSync(bin, { recursive: true });
      for (const command of binaries(frontend, key)) {
        const file = command + (platforms[key].os === 'win32' ? '.exe' : '');
        fs.writeFileSync(path.join(bin, file), 'fixture binary');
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
  assert.equal(platformKey('win32', 'arm64'), 'win32-arm64');
  assert.equal(platformKey('linux', 'x64', { header: {} }), 'linux-x64-musl');
  assert.equal(platformKey('linux', 'arm64', { header: {} }), 'linux-arm64-musl');
  assert.throws(() => platformKey('linux', 'ia32', { header: {} }), /Unsupported/);
  assert.throws(() => platformKey('freebsd', 'x64'), /Unsupported/);
  assert.throws(() => platformKey('win32', 'ia32'), /Unsupported/);
});

test('stages exact platform dependencies, Windows executables, libraries and notices', t => {
  const input = fixture(t);
  const source = path.join(input.artifacts, 'linux-x64-gnu/bald-pe');
  fs.mkdirSync(path.join(source, 'lib/bald'), { recursive: true });
  fs.writeFileSync(path.join(source, 'lib/bald/helper.so'), 'helper');
  if (process.platform !== 'win32') fs.symlinkSync('helper.so', path.join(source, 'lib/bald/alias.so'));
  fs.writeFileSync(path.join(source, 'bin/runtime.dll'), 'runtime');
  fs.writeFileSync(path.join(source, 'NOTICE'), 'third-party notices');
  prepare(input);
  for (const frontend of commands) {
    const manifest = JSON.parse(fs.readFileSync(path.join(input.output, frontend, 'package.json')));
    assert.equal(manifest.name, `@bald-linker/${frontend}`);
    assert.equal(manifest.description, "The world's fastest linker");
    assert.deepEqual(manifest.bin, { [frontend]: `native/bin/${frontend}.exe` });
    assert.deepEqual(manifest.scripts, { preinstall: 'node install.cjs' });
    assert.deepEqual(manifest.optionalDependencies, Object.fromEntries(input.selected.map(key => [`@bald-linker/${frontend}-${key}`, input.version])));
    const readme = fs.readFileSync(path.join(input.output, frontend, 'README.md'), 'utf8');
    assert.ok(readme.includes(`[Install \`@bald-linker/${frontend}\` with npm](#npm).`));
    assert.ok(readme.includes(`npm install -g --allow-scripts=@bald-linker/${frontend} @bald-linker/${frontend}@${input.version}\n`));
    for (const key of input.selected) {
      const bin = path.join(input.output, `${frontend}-${key}`, 'bin');
      const expected = binaries(frontend, key).map(command => command + (platforms[key].os === 'win32' ? '.exe' : ''));
      if (frontend === 'bald-pe' && key === 'linux-x64-gnu') expected.push('runtime.dll');
      assert.deepEqual(fs.readdirSync(bin).sort(), expected.sort());
      const payload = JSON.parse(fs.readFileSync(path.join(input.output, `${frontend}-${key}`, 'package.json')));
      assert.deepEqual(payload.bin, { [frontend]: `bin/${frontend}${platforms[key].os === 'win32' ? '.exe' : ''}` });
      assert.deepEqual(payload.os, [platforms[key].os]);
      assert.deepEqual(payload.cpu, [platforms[key].cpu]);
      assert.equal(payload.description, "The world's fastest linker");
      assert.equal(payload.scripts, undefined);
      if (key.startsWith('linux-')) {
        assert.deepEqual(payload.libc, [key.endsWith('-musl') ? 'musl' : 'glibc']);
      }
    }
  }
  assert.equal(fs.readFileSync(path.join(input.output, 'bald-pe-linux-x64-gnu/lib/bald/helper.so'), 'utf8'), 'helper');
  if (process.platform !== 'win32') {
    const alias = path.join(input.output, 'bald-pe-linux-x64-gnu/lib/bald/alias.so');
    assert.ok(fs.lstatSync(alias).isFile());
    assert.equal(fs.readFileSync(alias, 'utf8'), 'helper');
  }
  assert.equal(fs.readFileSync(path.join(input.output, 'bald-pe-linux-x64-gnu/NOTICE'), 'utf8'), 'third-party notices');
  assert.ok(!fs.existsSync(path.join(input.output, 'bald-elf-linux-x64-gnu/lib')));
  const linux = JSON.parse(fs.readFileSync(path.join(input.output, 'bald-linux-x64-gnu/package.json')));
  assert.deepEqual(linux.libc, ['glibc']);
  assert.deepEqual(linux.cpu, ['x64']);
  assert.throws(() => prepare(input), /already exists/);
});

test('Linux installers select musl payloads for every frontend', { skip: process.platform !== 'linux' }, t => {
  const key = `linux-${process.arch}-musl`;
  const input = fixture(t, [key]);
  prepare(input);
  for (const command of commands) {
    const wrapper = path.join(input.output, command);
    const modules = path.join(wrapper, 'node_modules/@bald-linker');
    fs.mkdirSync(modules, { recursive: true });
    fs.cpSync(path.join(input.output, `${command}-${key}`), path.join(modules, `${command}-${key}`), { recursive: true });
    const script = `process.report.getReport = () => ({ header: {} }); require(${JSON.stringify(path.join(wrapper, 'install.cjs'))}).install();`;
    run(process.execPath, ['-e', script]);
    assert.equal(fs.readFileSync(path.join(wrapper, 'native/bin', `${command}.exe`), 'utf8'), 'fixture binary');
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
  assert.throws(() => prepare({ ...input, frontends: ['bald', 'bald'] }), /at least one unique/);
  fs.unlinkSync(path.join(input.artifacts, 'linux-x64-gnu/bald-wasm/bin/bald-wasm-lto'));
  assert.throws(() => prepare(input), /Missing binary/);
  assert.ok(!fs.existsSync(input.output));
});

test('a standalone native release needs only its own binary and accepts a custom scope', t => {
  const input = { ...fixture(t, ['linux-x64-gnu'], ['bald-elf']), version: '1.0.0' };
  release('prepare', `--version=${input.version}`, '--scope=@example', '--artifacts', input.artifacts,
    '--output', input.output, '--platform=linux-x64-gnu', '--package=bald-elf');
  assert.deepEqual(fs.readdirSync(input.output).sort(), ['bald-elf', 'bald-elf-linux-x64-gnu']);
  const manifest = JSON.parse(fs.readFileSync(path.join(input.output, 'bald-elf/package.json')));
  assert.equal(manifest.name, '@example/bald-elf');
  assert.deepEqual(manifest.optionalDependencies, { '@example/bald-elf-linux-x64-gnu': input.version });
  const readme = fs.readFileSync(path.join(input.output, 'bald-elf/README.md'), 'utf8');
  assert.ok(readme.includes('npm install -g --allow-scripts=@example/bald-elf @example/bald-elf\n'));
  assert.ok(readme.includes('## Cold link benchmarks'));
  assert.ok(readme.includes('https://github.com/kevinheavey/bald/blob/main/clanker-docs/BENCHMARKS.md'));
  assert.ok(readme.includes('https://raw.githubusercontent.com/kevinheavey/bald/main/assets/bald-logo.jpg'));
  const platformReadme = fs.readFileSync(path.join(input.output, 'bald-elf-linux-x64-gnu/README.md'), 'utf8');
  assert.ok(platformReadme.includes('`@example/bald-elf-linux-x64-gnu` contains the native binary for `linux-x64-gnu`.'));
  assert.ok(platformReadme.includes('npm install -g --ignore-scripts @example/bald-elf-linux-x64-gnu\n'));
  assert.ok(platformReadme.includes('## Cold link benchmarks'));
});

test('rejects an unrelated linker in a frontend artifact tree', t => {
  const input = fixture(t, ['linux-x64-gnu'], ['bald-pe']);
  fs.writeFileSync(path.join(input.artifacts, 'linux-x64-gnu/bald-pe/bin/bald'), 'unrelated binary');
  assert.throws(() => prepare(input), /Unexpected linker bald/);
  assert.ok(!fs.existsSync(input.output));
});

function npm(args, options) {
  const cli = process.env.npm_execpath;
  return cli ? run(process.execPath, [cli, ...args], options) : run('npm', args, options);
}

function pack(directory) {
  const packed = JSON.parse(npm(['pack', '--json', '--ignore-scripts', '--offline'], { cwd: directory }));
  const [result] = Array.isArray(packed) ? packed : Object.values(packed);
  const files = result.files.map(file => file.path);
  assert.ok(files.includes('LICENSE'));
  assert.ok(files.includes('README.md'));
  assert.ok(!files.some(file => file.startsWith('test/') || file.startsWith('native/')));
  return path.join(directory, result.filename);
}

function compileFixture(root) {
  const source = path.join(root, 'fixture.rs');
  const executable = path.join(root, 'fixture.exe');
  fs.writeFileSync(source, `
fn main() {
    for arg in std::env::args().skip(1) {
        println!("{arg}");
    }
    eprintln!("fixture stderr");
    if let Ok(code) = std::env::var("BALD_NPM_TEST_EXIT") {
        std::process::exit(code.parse().unwrap());
    }
}
`);
  run('rustc', [source, '-o', executable]);
  return executable;
}

const windows = process.platform === 'win32';

function runInstalled(prefix, command, args, exitCode) {
  const bin = windows ? prefix : path.join(prefix, 'bin');
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== 'PATH'));
  env.PATH = bin;
  env.BALD_NPM_TEST_EXIT = String(exitCode);
  const options = { env, encoding: 'utf8' };
  let result;
  if (windows) {
    const shim = path.join(bin, `${command}.cmd`);
    const commandLine = [shim, ...args].map(arg => `"${arg}"`).join(' ');
    assert.doesNotMatch(fs.readFileSync(shim, 'utf8'), /\bnode(?:\.exe)?\b(?!_modules)/i);
    result = spawnSync(process.env.ComSpec, ['/d', '/s', '/c', `"${commandLine}"`], {
      ...options, windowsVerbatimArguments: true,
    });
  } else {
    const executable = path.join(bin, command);
    assert.ok(fs.lstatSync(executable).isSymbolicLink());
    result = spawnSync(executable, args, options);
  }
  assert.ifError(result.error);
  assert.equal(result.status, exitCode, result.stderr);
  assert.deepEqual(result.stdout.trimEnd().split(/\r?\n/), args);
  assert.match(result.stderr, /fixture stderr/);
}

test('tarballs install native commands globally without using Node at runtime', t => {
  const key = platformKey();
  const input = fixture(t, [key]);
  const scope = '@example';
  const nativeFixture = compileFixture(input.root);
  for (const command of commands) {
    const bin = path.join(input.artifacts, key, command, 'bin');
    const source = path.join(bin, command + (windows ? '.exe' : ''));
    fs.copyFileSync(nativeFixture, source);
  }
  const wasm = path.join(input.artifacts, key, 'bald-wasm');
  fs.mkdirSync(path.join(wasm, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(wasm, 'lib', 'helper'), 'fixture library');
  prepare({ ...input, scope });
  const args = ['--version', 'argument with spaces', '$(literal)', '--flag=a&b'];

  for (const command of commands) {
    const payload = `${command}-${key}`;
    const name = `${scope}/${payload}`;
    const payloadTarball = pack(path.join(input.output, payload));
    const directory = path.join(input.output, command);
    const installScript = path.join(directory, 'install.cjs');
    const missing = spawnSync(process.execPath, [installScript], { encoding: 'utf8' });
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /optional dependencies enabled/);
    assert.ok(missing.stderr.includes(`${name}@${input.version}`));

    // Resolve the optional dependency from a local tarball for the offline install.
    const file = path.join(directory, 'package.json');
    const manifest = JSON.parse(fs.readFileSync(file));
    manifest.optionalDependencies[name] = `file:${payloadTarball.replaceAll('\\', '/')}`;
    fs.writeFileSync(file, JSON.stringify(manifest));
    const prefix = path.join(input.root, `global ${command} with spaces`);
    const flags = ['install', '--global', '--offline', '--no-audit', '--no-fund'];
    const tarball = pack(directory);
    const allowScript = `--allow-scripts=file:${tarball.replaceAll('\\', '/')}`;
    npm([...flags, '--prefix', prefix, allowScript, tarball]);
    const modules = path.join(prefix, ...(windows ? [] : ['lib']), 'node_modules');
    const installed = path.join(modules, scope, command);
    const executable = path.join(installed, manifest.bin[command]);
    assert.ok(fs.readFileSync(executable).equals(fs.readFileSync(nativeFixture)));
    runInstalled(prefix, command, args, 37);
    if (command === 'bald-wasm') {
      // Only glibc Linux runs the LTO worker, so only it gets one.
      const shipsWorker = binaries(command, key).includes('bald-wasm-lto');
      const worker = 'bald-wasm-lto' + (windows ? '.exe' : '');
      assert.equal(fs.existsSync(path.join(installed, 'native', 'bin', worker)), shipsWorker);
      assert.equal(fs.readFileSync(path.join(installed, 'native', 'lib', 'helper'), 'utf8'), 'fixture library');

      // A rebuild repeats the install without leaving a second copy or losing the worker.
      npm(['rebuild', '--global', '--prefix', prefix, '--offline', allowScript, `${scope}/${command}`]);
      assert.equal(fs.existsSync(path.join(installed, 'native', 'bin', worker)), shipsWorker);

      const direct = path.join(input.root, 'direct platform package');
      npm([...flags, '--prefix', direct, '--ignore-scripts', payloadTarball]);
      runInstalled(direct, command, args, 0);
    }
  }
});
