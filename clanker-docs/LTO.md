# LTO build and runtime requirements

## ELF

ELF LTO uses the compiler's linker plugin. GCC uses `liblto_plugin` and
Clang uses `LLVMgold`. Install the plugin and runtime supplied by your
compiler toolchain. If discovery misses the plugin in a Nix store or another
toolchain prefix, set `BALD_LLVM_PLUGIN` to the absolute path of its
`LLVMgold.so`. See the [ELF LTO compatibility notes](compatibility.md#lto).

## Mach-O, PE/COFF, and WebAssembly

The SDK used to build Bald and the runtime used for a link are separate
selections. Building against LLVM A does not restrict LTO to LLVM A.

| Phase | Requirement |
| --- | --- |
| Source build that embeds an LLVM helper | A shared LLVM development SDK and compatible C++ compiler build the embedded helper. LLVM itself remains external. |
| Native-object linking | No LLVM runtime, headers, compiler, or helper cache is needed. |
| LTO with a matching embedded, installed, or cached helper | A compatible LLVM runtime. Headers and a C++ compiler are not needed for each link. The embedded helper needs usable private storage to be extracted. |
| LTO with another runtime and no matching helper | A matching shared development SDK and compiler can build and cache a helper once. Discovery checks both the selected libLTO wrapper and the loaded LLVM core library's SDK locations. |
| Runtime-only PE/Wasm installation without a matching helper | Insufficient for LTO. Supply a matching prebuilt helper or install the matching development SDK. A runtime version number alone does not guarantee helper ABI compatibility. |

Ordinary Mach-O LTO can use libLTO's C API when no helper is available,
including when the embedded helper cannot be extracted into its cache.
Controls that require a helper still fail; explicit helper overrides remain
strict. A prebuilt helper installed beside the runtime or linker can be used
without a writable extraction/build cache. `--verbose` reports helper failures
and the Mach-O C API fallback.

See the [Mach-O and PE LTO compatibility notes](compatibility.md#llvm-lto-mach-o-and-pe)
and the [WebAssembly LTO guide](../crates/bald-wasm/LTO.md) for backend selection.
