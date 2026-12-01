# Bald prebuilt linkers

Each npm package installs its matching command: `bald`, `bald-elf`, `bald-macho`,
`bald-pe`, or `bald-wasm`. Choose `bald` for the universal linker, or a standalone
frontend for a smaller download. npm needs Node.js 22 or newer for installation.
The installer package uses a one-time install script to place the executable and
any companion files from its optional platform dependency. After installation,
the command runs the native linker directly, without starting Node.js. npm uses
its standard command shims on Windows.

If npm requires script approval, allow the installer by name with
`npm install -g --allow-scripts=@bald-linker/bald @bald-linker/bald`. If you keep lifecycle scripts or
optional dependencies disabled, install the platform package directly, for example
`npm install -g --ignore-scripts @bald-linker/bald-darwin-arm64` on Apple Silicon.
All packages install from the npm registry and require no Rust toolchain.

Linux payloads cover glibc and musl (including Alpine) on x64 and ARM64.
The x64 glibc binaries require glibc 2.36 or newer.
The install script selects the libc variant used by Node.js. Available host
architectures and libc variants depend on the platforms included in this release.
Releases use the default LTO-enabled build. `bald`, `bald-macho`, and `bald-pe`
embed Bald's LLVM helper. `bald-elf` loads the compiler's GNU LTO plugin.
Only the standalone `bald-wasm` package ships the `bald-wasm-lto` worker.
LLVM/GCC runtime dependencies for LTO still apply; these packages do not install
a compiler SDK or LLVM runtime.
See the [project installation guide](https://github.com/kevinheavey/bald#installing)
for LTO requirements and source installation on other platforms.
