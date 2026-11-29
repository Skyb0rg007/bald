'use strict';

const path = require('node:path');
const { spawnSync } = require('node:child_process');
const distribution = require('../platforms.json');

const platforms = Object.fromEntries(distribution.platforms.map(platform => [platform.key, platform]));
const packages = Object.fromEntries(distribution.frontends.map(({ name, binaries }) => [name, binaries]));
const commands = Object.keys(packages);
const root = path.join(__dirname, '../..');
const target = path.resolve(root, process.env.CARGO_TARGET_DIR ?? 'target');
const executable = path.join(target, 'debug', process.platform === 'win32' ? 'bald-npm-release.exe' : 'bald-npm-release');
let built = false;

function run(command, args) {
  const result = spawnSync(command, args, { cwd: root, encoding: 'utf8' });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(result.stderr || result.stdout);
}

function release(...args) {
  if (!built) {
    run('cargo', ['build', '--locked', '-q', '-p', 'bald-npm-release', '--target-dir', target]);
    built = true;
  }
  run(executable, args);
}

function prepare({ version, scope, artifacts, output, selected, frontends }) {
  release('prepare', '--version', String(version), '--artifacts', artifacts, '--output', output,
    ...selected.flatMap(key => ['--platform', key]),
    ...(frontends ?? []).flatMap(name => ['--package', name]),
    ...(scope === undefined ? [] : ['--scope', String(scope)]));
}

module.exports = { platforms, packages, commands, release, prepare };
