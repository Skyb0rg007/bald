# Environment configuration

The dependency-free `bald-env` crate snapshots the core controls once per
process, and linker phases use its typed accessors. Prefer a command-line
option where one exists.

## Supported controls

| Variable | Values | Effect |
|---|---|---|
| `BALD_CACHE` | unset, `0`/`off`, or a path | Uses the default per-output cache (`<output>.bald-cache`), disables caching, or keeps the cache at that path. Outputs sharing a path reuse parse tables only; see the [compatibility reference](docs/compatibility.md#parse-cache-and-incremental-relinking). |
| `BALD_PERSONALITY` | `gnu` or `lld` | Chooses GNU ld's or LLD's linking behaviour for ELF links run as `bald`, `bald-elf` or `ld`; LLD's is the default. `--personality=` and the names `ld.lld` and `ld.bfd` take precedence (see the [README](README.md#usage)). |
| `RAYON_NUM_THREADS` | positive integer | Overrides automatic worker-pool sizing when `--threads` is absent. |
| `BALD_LTO_ADAPTER` | path | Advanced override for the automatically discovered LLVM LTO helper, like `--lto-adapter=PATH`; see [troubleshooting and packaging](crates/bald-wasm/LTO.md#advanced-overrides). |
| `BALD_LARGE_PAGES` | `0` | Windows only: disables large-page allocation, which is otherwise used when the account may lock pages in memory (see the [README](README.md#development)). |

## Private handshakes

These are implementation details, listed so the inventory is complete. They
are not user configuration.

- `BALD_INTERNAL_GCC_MAKE_ROUTE`: passed from Bald to its GCC LTO make
  wrapper.
- `BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE`: narrows the branch range (AArch64,
  and ARM and PowerPC below their own limits) so integration tests can force
  veneers and thunks. Values outside 1 to 2^27 are ignored.
- `BALD_INTERNAL_TEST_PE_REPLACE=0`: keeps PE relinks to the in-place patch so
  tests can prove it alone.
- `BALD_INTERNAL_VERIFY_OUTPUT`: a program that checks each output. Bald
  links in a child process, then runs `PROGRAM -- ARGV0 ARGS...` and fails if
  it does. `scripts/verify-output.py` is the checker (see
  [scripts/README.md](scripts/README.md)).

## Test-only variables

Test suites read `BALD_MOLD`, `BALD_TEST_CLANG`, `BALD_TEST_LTO_ADAPTER`,
`BALD_TEST_LTO_LIBRARY`, `BALD_TEST_WASM_METADATA_BACKEND`,
`BALD_REQUIRE_LLVM_MC` and `BALD_REQUIRE_PE_LTO` to locate or require
optional tools. `BALD_REFERENCE_LLD` replaces the pinned toolchain's
`rust-lld` as the reference LLD (see the [README](README.md#development)).
`BALD_REFERENCE_GNU_LD` replaces the host `ld` as the GNU reference in the
script-layout suites, which follow GNU ld 2.44. `BALD_REFERENCE_MINGW_LD`
does the same for the PE suites' x86-64 MinGW ld (default: the 2.44 build
`scripts/build-gnu-ld.sh` installs under `/opt/bald-test`, else the host's
`x86_64-w64-mingw32-ld`). `BALD_TEST_CONFIGURED_RUNTIME_CHILD` and
`BALD_TEST_LARGE_PAGE_BACKOFF_CHILD` mark test subprocesses.

`BALD_TEST_SYSROOT_PREFIX` prepends a directory to cross-test sysroot paths,
allowing extracted cross toolchains to run without installation into `/usr`.

`BALD_TEST_I386_RUNNER` supplies an emulator for i386 IFUNC audit programs when
the host kernel cannot execute 32-bit ELF binaries directly.
