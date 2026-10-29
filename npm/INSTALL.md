# Bald prebuilt linkers

Each npm package installs its matching command: `bald`, `bald-elf`, `bald-macho`,
`bald-pe`, or `bald-wasm`. Choose `bald` for the universal linker, or a standalone
frontend for a smaller download. Node.js 22 or newer is required. Your package
manager installs the matching native payload through optional dependencies; keep those enabled.
No install scripts, Rust toolchain, or downloads outside the npm registry are
needed to install the package.

Linux payloads cover glibc and musl (including Alpine) on x64 and ARM64.
The launcher selects the libc variant used by Node.js. Available host
architectures and libc variants depend on the platforms included in this release.
Releases use the default LTO-enabled build. `bald`, `bald-macho`, and `bald-pe`
embed Bald's LLVM helper. `bald-elf` loads the compiler's GNU LTO plugin.
Only the standalone `bald-wasm` package ships the `bald-wasm-lto` worker.
LLVM/GCC runtime dependencies for LTO still apply; these packages do not install
a compiler SDK or LLVM runtime.
See the [project installation guide](https://github.com/kevinheavey/bald#installing)
for LTO requirements and source installation on other platforms.
