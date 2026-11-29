#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { platforms, commands, packages } = require('./platforms.cjs');

function prepare({ version, scope = '@bald-linker', artifacts, output, selected, frontends = commands }) {
  const number = '(?:0|[1-9][0-9]*)';
  const pre = '(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)';
  if (typeof version !== 'string' || version !== version.trim()
      || !new RegExp(`^${number}\\.${number}\\.${number}(?:-${pre}(?:\\.${pre})*)?$`).test(version)) {
    throw new Error('Supply an exact SemVer version, without a v prefix or build metadata.');
  }
  if (typeof scope !== 'string' || scope !== scope.trim() || !/^@[a-z0-9][a-z0-9-]*$/.test(scope)
      || commands.some(command => `${scope}/${command}-linux-arm64-musl`.length > 214)) {
    throw new Error('Scope must look like @bald-linker and fit npm package name limits.');
  }
  if (!selected?.length || new Set(selected).size !== selected.length) {
    throw new Error('Select at least one unique --platform.');
  }
  if (!frontends.length || new Set(frontends).size !== frontends.length) {
    throw new Error('Select at least one unique --package.');
  }
  for (const command of frontends) {
    if (!commands.includes(command)) throw new Error(`Unknown package: ${command}`);
  }
  // Validate every input before creating output; never merge into an old release.
  for (const key of selected) {
    if (!Object.hasOwn(platforms, key)) throw new Error(`Unknown platform: ${key}`);
    for (const frontend of frontends) {
      for (const command of packages[frontend]) {
        const file = path.join(artifacts, key, frontend, 'bin', command + (platforms[key].os === 'win32' ? '.exe' : ''));
        if (!fs.statSync(file).isFile() || fs.statSync(file).size === 0) throw new Error(`Missing or empty binary: ${file}`);
      }
      // Do not silently turn a small frontend package into an all-in-one bundle.
      const bin = path.join(artifacts, key, frontend, 'bin');
      for (const other of [...commands, 'bald-wasm-lto']) {
        if (!packages[frontend].includes(other) && fs.existsSync(path.join(bin, other + (platforms[key].os === 'win32' ? '.exe' : '')))) {
          throw new Error(`Unexpected linker ${other} in ${bin}`);
        }
      }
    }
  }
  if (fs.existsSync(output)) throw new Error(`Output already exists: ${output}`);
  const common = {
    version, license: 'MIT', repository: { type: 'git', url: 'https://github.com/kevinheavey/bald.git' },
    publishConfig: { access: 'public' }, engines: { node: '>=22' },
  };
  function writePackage(dir, manifest) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest, null, 2) + '\n');
    fs.copyFileSync(path.join(__dirname, '../LICENSE'), path.join(dir, 'LICENSE'));
  }
  for (const frontend of frontends) {
    const payloadBase = `${scope}/${frontend}`;
    for (const key of selected) {
      const platform = platforms[key];
      const dir = path.join(output, `${frontend}-${key}`);
      writePackage(dir, {
        ...common, name: `${payloadBase}-${key}`, description: `Prebuilt ${frontend} for ${key}`,
        os: [platform.os], cpu: [platform.cpu], ...(platform.libc ? { libc: [platform.libc] } : {}),
        bin: { [frontend]: `bin/${frontend}${platform.os === 'win32' ? '.exe' : ''}` },
        files: ['bin/', 'lib/', 'licenses/', 'NOTICE'],
      });
      const source = path.join(artifacts, key, frontend);
      fs.cpSync(path.join(source, 'bin'), path.join(dir, 'bin'), { recursive: true, dereference: true });
      for (const command of packages[frontend]) {
        const file = command + (platform.os === 'win32' ? '.exe' : '');
        fs.chmodSync(path.join(dir, 'bin', file), 0o755);
      }
      // Preserve release-provided helper catalogs and runtime libraries verbatim.
      if (fs.existsSync(path.join(source, 'lib'))) {
        fs.cpSync(path.join(source, 'lib'), path.join(dir, 'lib'), { recursive: true, dereference: true });
      }
      for (const entry of ['licenses', 'NOTICE']) {
        if (fs.existsSync(path.join(source, entry))) {
          fs.cpSync(path.join(source, entry), path.join(dir, entry), { recursive: true, dereference: true });
        }
      }
      fs.writeFileSync(path.join(dir, 'README.md'), `# ${payloadBase}-${key}\n\nThis package installs the native ${frontend} command for ${key} without lifecycle scripts. See the [installation guide](https://github.com/kevinheavey/bald#installing) for LTO runtime requirements.\n`);
    }
    const dir = path.join(output, frontend);
    writePackage(dir, {
      ...common, name: frontend, description: `Prebuilt ${frontend} linker with LTO support`,
      bin: { [frontend]: `native/bin/${frontend}.exe` },
      scripts: { preinstall: 'node install.cjs' },
      files: ['install.cjs', 'platforms.cjs'],
      optionalDependencies: Object.fromEntries(selected.map(key => [`${payloadBase}-${key}`, version])),
    });
    for (const file of ['install.cjs', 'platforms.cjs']) fs.copyFileSync(path.join(__dirname, file), path.join(dir, file));
    fs.copyFileSync(path.join(__dirname, 'INSTALL.md'), path.join(dir, 'README.md'));
  }
}

if (require.main === module) {
  try {
    const { values } = parseArgs({ options: {
      version: { type: 'string' }, scope: { type: 'string', default: '@bald-linker' },
      artifacts: { type: 'string' }, output: { type: 'string' }, platform: { type: 'string', multiple: true },
      package: { type: 'string', multiple: true },
    } });
    if (!values.artifacts || !values.output) throw new Error('Required: --version VERSION --artifacts DIR --output DIR --platform KEY [--platform KEY ...]');
    prepare({ ...values, selected: values.platform, frontends: values.package });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
exports.prepare = prepare;
