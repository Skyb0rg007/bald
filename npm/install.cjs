'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { platforms, frontends } = require('./platforms.json');

function platformKey(os = process.platform, cpu = process.arch, report) {
  let suffix = '';
  if (os === 'linux') {
    report ??= process.report.getReport();
    suffix = report.header?.glibcVersionRuntime ? '-gnu' : '-musl';
  }
  const key = `${os}-${cpu}${suffix}`;
  if (!platforms.some(platform => platform.key === key)) throw new Error(`Unsupported Bald npm host: ${key}. Install from source with Cargo.`);
  return key;
}

function install() {
  const manifest = require('./package.json');
  const command = manifest.name;
  if (!frontends.some(frontend => frontend.name === command)) throw new Error(`Unknown Bald command: ${command}`);
  const key = platformKey();
  const payload = `${command}-${key}`;
  const name = Object.keys(manifest.optionalDependencies)
    .find(dependency => dependency.endsWith(`/${payload}`));
  if (!name) throw new Error(`${manifest.name}@${manifest.version} does not include a build for ${key}. Install from source with Cargo.`);
  let packageFile;
  try {
    packageFile = require.resolve(`${name}/package.json`);
  } catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error;
    throw new Error(`Missing ${name}@${manifest.version}. Reinstall with optional dependencies enabled or install the platform package directly.`);
  }
  const installed = JSON.parse(fs.readFileSync(packageFile, 'utf8'));
  if (installed.version !== manifest.version) {
    throw new Error(`Expected ${name}@${manifest.version}, found ${installed.version}. Reinstall ${manifest.name}.`);
  }

  const source = path.dirname(packageFile);
  const destination = path.join(__dirname, 'native');
  const stage = fs.mkdtempSync(path.join(__dirname, '.bald-install-'));
  try {
    const copy = { recursive: true, mode: fs.constants.COPYFILE_FICLONE };
    fs.cpSync(path.join(source, 'bin'), path.join(stage, 'bin'), copy);
    const libraries = path.join(source, 'lib');
    if (fs.existsSync(libraries)) fs.cpSync(libraries, path.join(stage, 'lib'), copy);

    // npm needs a single bin path on all hosts. The .exe suffix lets its
    // Windows shims target an executable, and is also valid on Unix.
    if (process.platform !== 'win32') {
      fs.renameSync(path.join(stage, 'bin', command), path.join(stage, 'bin', `${command}.exe`));
    }
    fs.rmSync(destination, { recursive: true, force: true });
    fs.renameSync(stage, destination);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

if (require.main === module) {
  try {
    install();
  } catch (error) {
    console.error(`bald: ${error.message}`);
    process.exitCode = 1;
  }
}

exports.platformKey = platformKey;
exports.install = install;
