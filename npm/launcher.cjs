'use strict';

const { spawnSync } = require('node:child_process');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { platforms, commands } = require('./platforms.cjs');

function platformKey(os = process.platform, cpu = process.arch, report) {
  let suffix = '';
  if (os === 'linux') {
    report ??= process.report.getReport();
    suffix = report.header?.glibcVersionRuntime ? '-gnu' : '-musl';
  }
  const key = `${os}-${cpu}${suffix}`;
  if (!Object.hasOwn(platforms, key)) throw new Error(`Unsupported Bald npm host: ${key}. Install from source with Cargo.`);
  return key;
}

function run(command) {
  try {
    if (!commands.includes(command)) throw new Error(`Unknown Bald command: ${command}`);
    const manifest = require('./package.json');
    if (!Object.hasOwn(manifest.bin, command)) throw new Error(`This package does not provide ${command}`);
    const name = `${manifest.name}-${platformKey()}`;
    let packageFile;
    try {
      packageFile = require.resolve(`${name}/package.json`);
    } catch (error) {
      if (error.code !== 'MODULE_NOT_FOUND') throw error;
      throw new Error(`Missing ${name}@${manifest.version}. Reinstall ${manifest.name} with optional dependencies enabled (omit --omit=optional).`);
    }
    const installed = JSON.parse(readFileSync(packageFile, 'utf8'));
    if (installed.version !== manifest.version) {
      throw new Error(`Expected ${name}@${manifest.version}, found ${installed.version}. Reinstall ${manifest.name}.`);
    }
    const executable = path.join(path.dirname(packageFile), 'bin', command + (process.platform === 'win32' ? '.exe' : ''));
    const result = spawnSync(executable, process.argv.slice(2), { stdio: 'inherit' });
    if (result.error) throw result.error;
    if (result.signal) {
      process.kill(process.pid, result.signal);
      return;
    }
    process.exitCode = result.status ?? 1;
  } catch (error) {
    console.error(`bald: ${error.message}`);
    process.exitCode = 1;
  }
}

exports.platformKey = platformKey;
exports.run = run;
