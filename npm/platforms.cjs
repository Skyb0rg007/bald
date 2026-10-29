'use strict';

// Host platforms, independent of the object formats a linker can produce.
exports.platforms = {
  'linux-x64-gnu': { os: 'linux', cpu: 'x64', libc: 'glibc', target: 'x86_64-unknown-linux-gnu' },
  'linux-arm64-gnu': { os: 'linux', cpu: 'arm64', libc: 'glibc', target: 'aarch64-unknown-linux-gnu' },
  'linux-x64-musl': { os: 'linux', cpu: 'x64', libc: 'musl', target: 'x86_64-unknown-linux-musl' },
  'linux-arm64-musl': { os: 'linux', cpu: 'arm64', libc: 'musl', target: 'aarch64-unknown-linux-musl' },
  'darwin-x64': { os: 'darwin', cpu: 'x64', target: 'x86_64-apple-darwin' },
  'darwin-arm64': { os: 'darwin', cpu: 'arm64', target: 'aarch64-apple-darwin' },
  'win32-x64': { os: 'win32', cpu: 'x64', target: 'x86_64-pc-windows-msvc' },
};
// The universal executable handles Wasm in-process. Only bald-wasm needs the
// separate loader host; native frontends embed their own LTO helper at build time.
exports.packages = {
  bald: ['bald'],
  'bald-elf': ['bald-elf'],
  'bald-macho': ['bald-macho'],
  'bald-pe': ['bald-pe'],
  'bald-wasm': ['bald-wasm', 'bald-wasm-lto'],
};
exports.commands = Object.keys(exports.packages);
