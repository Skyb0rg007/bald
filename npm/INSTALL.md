# Bald

```sh
npm install -g --allow-scripts=@bald-linker/bald @bald-linker/bald
bald --version
```

Installation requires Node.js 22 or newer. The installed command runs the native linker directly.

To install with `--ignore-scripts`, install the matching platform package directly.

- [Clang, GCC, and Cargo setup](https://github.com/kevinheavey/bald#using-bald-from-a-compiler)
- [LTO requirements](https://github.com/kevinheavey/bald/blob/main/crates/bald-wasm/LTO.md#build-time-and-runtime-requirements)
