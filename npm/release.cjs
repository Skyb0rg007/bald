#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { commands, platforms } = require('./platforms.cjs');

function execute(program, args, options = {}) {
  // npm.cmd cannot be executed directly on Windows. Invoke npm's JS entry
  // point with Node, preserving argument boundaries without using a shell.
  if (program === 'npm' && process.platform === 'win32') {
    const cli = process.env.npm_execpath?.endsWith('npm-cli.js')
      ? process.env.npm_execpath
      : path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js');
    if (!fs.existsSync(cli)) throw new Error('Cannot locate npm-cli.js beside Node; run this tool through npm or install npm beside Node.');
    args = [cli, ...args];
    program = process.execPath;
  }
  const result = spawnSync(program, args, { encoding: 'utf8', ...options });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${program} ${args.join(' ')} failed: ${result.stderr || result.stdout}`);
  return result.stdout;
}

function plan(tag, release, root = path.join(__dirname, '..')) {
  const version = tag.replace(/^v/, '');
  const numeric = '(?:0|[1-9][0-9]*)';
  const pre = '(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)';
  if (version !== version.trim() || !new RegExp(`^${numeric}\\.${numeric}\\.${numeric}(?:-${pre}(?:\\.${pre})*)?$`).test(version)) {
    throw new Error('Release tag must be an exact SemVer version, optionally prefixed with v.');
  }
  if (release.tagName !== tag || release.isDraft) throw new Error('Select a published GitHub release for this exact tag.');
  const prerelease = version.includes('-');
  if (Boolean(release.isPrerelease) !== prerelease) throw new Error('GitHub prerelease status must match the SemVer prerelease suffix.');
  for (const command of commands) {
    const cargo = fs.readFileSync(path.join(root, 'crates', command, 'Cargo.toml'), 'utf8');
    const current = cargo.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
    if (current !== version) throw new Error(`${command} Cargo version ${current} does not match release ${version}.`);
  }
  return { version, npm_tag: prerelease ? 'next' : 'latest' };
}

function integrity(file) {
  return 'sha512-' + createHash('sha512').update(fs.readFileSync(file)).digest('base64');
}

function pack(input, output, run = execute) {
  fs.mkdirSync(output, { recursive: true });
  const entries = [];
  // Publish order: every payload first, then the five launchers.
  const directories = commands.flatMap(command => Object.keys(platforms).map(key => `${command}-${key}`)).concat(commands);
  for (const directory of directories) {
    const cwd = path.resolve(input, directory);
    const manifest = JSON.parse(fs.readFileSync(path.join(cwd, 'package.json')));
    const [packed] = JSON.parse(run('npm', ['pack', '--json', '--ignore-scripts', '--offline', '--pack-destination', path.resolve(output)], { cwd }));
    entries.push({ name: manifest.name, version: manifest.version, file: packed.filename, integrity: integrity(path.join(output, packed.filename)) });
  }
  fs.writeFileSync(path.join(output, 'npm-release.json'), JSON.stringify(entries, null, 2) + '\n');
  return entries;
}

function validatePackages(entries, directory, scope, version) {
  const expected = commands.flatMap(command => Object.keys(platforms).map(key => `${scope}/${command}-${key}`)).concat(commands.map(command => `${scope}/${command}`));
  if (JSON.stringify(entries.map(entry => entry.name)) !== JSON.stringify(expected)) {
    throw new Error('Release inventory must contain all platform payloads followed by all launchers.');
  }
  for (const entry of entries) {
    if (entry.version !== version || !entry.file.endsWith('.tgz') || path.basename(entry.file) !== entry.file) {
      throw new Error(`Invalid release entry: ${entry.name}`);
    }
    if (integrity(path.join(directory, entry.file)) !== entry.integrity) throw new Error(`Tarball integrity mismatch: ${entry.file}`);
  }
}

function publish(directory, scope, version, tag, run = execute) {
  if (!['latest', 'next'].includes(tag) || (version.includes('-') ? tag !== 'next' : tag !== 'latest')) {
    throw new Error('Stable releases use latest; prereleases use next.');
  }
  const entries = JSON.parse(fs.readFileSync(path.join(directory, 'npm-release.json')));
  validatePackages(entries, directory, scope, version);
  for (const entry of entries) {
    let existing;
    try {
      existing = JSON.parse(run('npm', ['view', `${entry.name}@${version}`, 'dist.integrity', '--json']));
    } catch (error) {
      if (!error.message.includes('E404')) throw error;
    }
    if (existing) {
      if (existing !== entry.integrity) throw new Error(`${entry.name}@${version} already exists with different contents.`);
      console.log(`Already published: ${entry.name}@${version}`);
    } else {
      run('npm', ['publish', path.resolve(directory, entry.file), '--access', 'public', '--ignore-scripts', '--tag', tag], { stdio: 'inherit' });
    }
  }
}

if (require.main === module) {
  try {
    const [mode, ...args] = process.argv.slice(2);
    if (mode === 'plan') {
      const result = plan(process.env.RELEASE_TAG, JSON.parse(fs.readFileSync(args[0])));
      result.sha = execute('git', ['rev-parse', 'HEAD']).trim();
      fs.appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(result).map(([key, value]) => `${key}=${value}\n`).join(''));
    } else if (mode === 'pack') {
      pack(...args);
    } else if (mode === 'publish') {
      publish(...args);
    } else {
      throw new Error('Usage: release.cjs plan RELEASE_JSON | pack INPUT OUTPUT | publish DIR SCOPE VERSION TAG');
    }
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
exports.plan = plan;
exports.pack = pack;
exports.publish = publish;
exports.validatePackages = validatePackages;
