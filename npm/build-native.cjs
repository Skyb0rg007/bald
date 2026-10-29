#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { commands, packages, platforms } = require('./platforms.cjs');

function run(program, args, options = {}) {
  const result = spawnSync(program, args, { stdio: 'inherit', ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${program} failed (${result.status})`);
  return result.stdout;
}

function build(key) {
  if (!Object.hasOwn(platforms, key)) throw new Error(`Unknown platform: ${key}`);
  const host = run('rustc', ['-vV'], { stdio: 'pipe', encoding: 'utf8' }).match(/^host: (.+)$/m)?.[1];
  if (host !== platforms[key].target) throw new Error(`Expected native host ${platforms[key].target}, found ${host}.`);
  const env = { ...process.env };
  // Dynamic musl is required to load LLVM and GNU plugins with LTO enabled.
  if (key.endsWith('-musl')) env.RUSTFLAGS = '-Ctarget-feature=-crt-static';
  if (key.endsWith('-gnu')) env.RUSTFLAGS = '-Clink-arg=-Wl,-z,pack-relative-relocs';
  run('cargo', ['build', '--release', '--locked', '--config', 'profile.release.strip="debuginfo"', ...commands.flatMap(command => ['-p', command])], { env });
  const metadata = JSON.parse(run('cargo', ['metadata', '--locked', '--format-version', '1', '--filter-platform', host], { env, stdio: 'pipe', encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }));
  const licenses = path.resolve('target/npm-dependency-licenses');
  collectLicenses(metadata, licenses);
  const suffix = platforms[key].os === 'win32' ? '.exe' : '';
  for (const command of commands) {
    const directory = path.resolve('target/npm-artifacts', key, command, 'bin');
    fs.mkdirSync(directory, { recursive: true });
    fs.cpSync(licenses, path.join(directory, '../licenses'), { recursive: true });
    for (const binary of packages[command]) {
      const destination = path.join(directory, binary + suffix);
      fs.copyFileSync(path.resolve('target/release', binary + suffix), destination);
      fs.chmodSync(destination, 0o755);
      run(destination, ['--version']);
      run(destination, ['--help'], { stdio: 'pipe' });
    }
  }
  smoke(key);
}

function smoke(key, root = path.resolve('target/npm-artifacts', key)) {
  const suffix = platforms[key].os === 'win32' ? '.exe' : '';
  // Test LTO from staged binaries, not a build-tree executable. LLVM remains an
  // external runtime; the embedded helper must work without building on demand.
  const temporary = fs.mkdtempSync(path.resolve('target/npm-lto-smoke-'));
  const cache = path.join(temporary, 'cache');
  const smokeEnv = { ...process.env, XDG_CACHE_HOME: cache, LOCALAPPDATA: cache };
  try {
    const source = path.join(temporary, 'f.c');
    fs.writeFileSync(source, 'int f(void) { return 42; }\n');
    const clang = process.env.CLANG || 'clang';
    for (const [frontend, target, magic, options, universal] of [
      ['bald-wasm', 'wasm32-unknown-unknown', '0061736d', ['--no-entry', '--export=f'], ['--wasm']],
      ['bald-macho', 'arm64-apple-macos11', 'cffaedfe', ['-dylib', '-arch', 'arm64', '-platform_version', 'macos', '11.0', '11.0'], []],
      ['bald-pe', 'x86_64-pc-windows-msvc', '4d5a', ['/entry:f', '/subsystem:console'], []],
    ]) {
      const object = path.join(temporary, `${frontend}.o`);
      run(clang, ['-target', target, '-flto', '-c', source, '-o', object]);
      for (const command of [frontend, 'bald']) {
        const executable = path.join(root, command, 'bin', command + suffix);
        const output = path.join(temporary, `${frontend}-${command}.out`);
        const outputFlags = frontend === 'bald-pe' ? [`/out:${output}`] : ['-o', output];
        run(executable, [...(command === 'bald' ? universal : []), ...options, object, ...outputFlags], { env: smokeEnv });
        if (!fs.readFileSync(output).subarray(0, magic.length / 2).equals(Buffer.from(magic, 'hex'))) {
          throw new Error(`Invalid ${frontend} LTO output from ${command}`);
        }
      }
    }
    const helpers = path.join(cache, 'bald/lto');
    if (!fs.existsSync(helpers) || fs.existsSync(path.join(helpers, 'built')) || fs.readdirSync(helpers).length === 0) {
      throw new Error('LTO smoke tests must use the embedded helper without compiling one on demand.');
    }
    if (platforms[key].os === 'linux') {
      // Verify actual host executables and the compiler-provided GNU LTO plugin.
      const main = path.join(temporary, 'main.c');
      fs.writeFileSync(main, 'int main(void) { return 0; }\n');
      for (const command of ['bald', 'bald-elf']) {
        const bin = path.join(root, command, 'bin');
        const aliases = path.join(temporary, command);
        fs.mkdirSync(aliases);
        fs.symlinkSync(path.join(bin, command), path.join(aliases, 'ld'));
        const output = path.join(temporary, `${command}-gcc-lto`);
        run('gcc', ['-flto', '-B', aliases + '/', main, '-o', output]);
        run(output, []);
      }
    }
  } finally {
    fs.rmSync(temporary, { recursive: true, force: true });
  }
}

function collectLicenses(metadata, destination) {
  fs.mkdirSync(destination, { recursive: true });
  const nodes = new Map(metadata.resolve.nodes.map(node => [node.id, node]));
  const included = new Set();
  function visit(id) {
    if (included.has(id)) return;
    included.add(id);
    for (const dependency of nodes.get(id).deps) {
      if (dependency.dep_kinds.some(kind => kind.kind !== 'dev')) visit(dependency.pkg);
    }
  }
  for (const pkg of metadata.packages) if (commands.includes(pkg.name)) visit(pkg.id);
  const inventory = [];
  for (const pkg of metadata.packages) {
    if (!included.has(pkg.id) || metadata.workspace_members.includes(pkg.id)) continue;
    const directory = path.dirname(pkg.manifest_path);
    const output = path.join(destination, `${pkg.name}-${pkg.version}`);
    fs.mkdirSync(output, { recursive: true });
    const files = fs.readdirSync(directory).filter(file => /(?:^|[._-])(licen[cs]es?|copying|notice|copyright)(?:[._-]|$)/i.test(file));
    if (pkg.license_file) {
      const file = path.resolve(directory, pkg.license_file);
      fs.cpSync(file, path.join(output, path.basename(file)), { recursive: true, dereference: true });
    }
    if (!files.length && !pkg.license_file) throw new Error(`No license text found for ${pkg.name}@${pkg.version}`);
    for (const file of files) fs.cpSync(path.join(directory, file), path.join(output, file), { recursive: true, dereference: true });
    inventory.push({ name: pkg.name, version: pkg.version, license: pkg.license, repository: pkg.repository });
  }
  fs.writeFileSync(path.join(destination, 'dependencies.json'), JSON.stringify(inventory, null, 2) + '\n');
}

if (require.main === module) {
  try { build(process.argv[2]); } catch (error) { console.error(error.message); process.exitCode = 1; }
}
exports.build = build;
exports.collectLicenses = collectLicenses;
exports.smoke = smoke;
