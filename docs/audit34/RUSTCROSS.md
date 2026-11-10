# Audit 34 — RUSTCROSS (Rust cross-compiled to 9 targets, run under qemu-user)

Round 16 strict criteria.

No distinct bugs were found. No regression tests were added.

## Method

rustc 1.99.1 (`stable` toolchain; targets added with
`rustup target add --toolchain stable`; the pinned 1.99.0 toolchain was
not touched) compiled each program or crate test suite once. A wrapper
linker (`-C linker=<wrapper>`) linked the same inputs four times, and every
output was run:

* bald, GNU personality (`ld` symlink, picked with gcc `-B`);
* bald, ld.lld personality (`ld.lld` symlink, `-B` plus `-fuse-ld=lld`);
* LLD 23.1.1 (`target/reference-lld/*/ld.lld`);
* GNU ld 2.44 (Ubuntu `binutils-<triple>` 2.44-3ubuntu1.3 cross packages).

The driver was the cross gcc 13: the system packages for AArch64 and
RISC-V, and extracted Ubuntu noble `gcc-13-<triple>` packages with glibc
2.39 cross sysroots for the rest. The binaries ran under qemu-user 8.

Pitfall: if the linker passed to rustc does not have a `gcc`/`cc`-style
name, rustc 1.99 adds `-B…/gcc-ld -fuse-ld=lld` and gcc runs rust-lld
instead of the linker selected with `-B`. The first pass fell into this
trap. All of it was redone with a `*-gcc`-named wrapper. That wrapper also
checks `.comment` after every link: the GNU-mode outputs must not contain
`Linker: LLD` and the LLD output must contain it.

The comparison checked full stdout, stderr and exit status, after masking
addresses and thread ids. For test suites it also compared the sorted
per-test `ok`/`FAILED` lines.

## Coverage

Targets: aarch64, riscv64gc, armv7 (gnueabihf), powerpc64le, s390x, i686
and loongarch64 `-linux-gnu`, plus aarch64 and x86_64 `-linux-musl`
(fully static).

* **Test suites** (`cargo test --no-run`, run with `--test-threads 4`):
  serde_json (8 binaries), hashbrown (6), itoa, crc32fast, aho-corasick,
  memchr, miniz_oxide and gimli (491 tests). They ran in the debug profile
  on all 7 glibc targets and aarch64-musl. They ran again with
  `opt-level=3, lto=fat, codegen-units=4` on loongarch64, ppc64le, armv7,
  riscv64 and s390x. Pass lists were the same across all four linkers.
* **std-heavy program** (threads plus `thread_local!` with const and lazy
  initializers, `catch_unwind` with drop counting, a panic in a thread,
  `RUST_BACKTRACE=1` panic backtraces with symbol names and, with
  debuginfo, file:line, `Backtrace::force_capture`, HashMap/BTreeMap, dyn
  Fn, Mutex). It was built 24 ways per target: `-O0`/`-O2`, `lto=fat`/`thin`,
  `panic=abort`, `relocation-model=static`/`pic`, `+crt-static` (static-pie
  and static non-PIE), `debuginfo=2` with `split-debuginfo=packed|unpacked`,
  `--icf=all` (ld.lld mode), `link-dead-code --no-gc-sections`,
  `-z lazy` (PIE and non-PIE), `pack-relative-relocs`,
  `--hash-style=sysv`, `separate-code` with 64 KiB pages, `-z norelro`,
  `--no-relax`, `--emit-relocs`, `--export-dynamic -Bsymbolic-functions`,
  and `cgu=1 fat-LTO -O3 -z lazy`.
* **linkme/ctor-style program**: `#[used]` records in a custom section
  read through `__start_`/`__stop_` under `--gc-sections`, `.init_array`
  (with priority), `.fini_array`, static tables of dyn closures and
  references, and i128 arithmetic. Built at `-O0`, `-O2`, fat LTO, static
  and `--icf=all` on 8 targets.
* **cdylib loaded with `dlopen`** from a Rust host: TLS in the library,
  panics caught inside it, a function-pointer table, threads, a backtrace
  from inside the library. Tried every library/host linker pairing at
  `-O0`, `-O2`, fat LTO and pic+debuginfo.
* **Rust `dylib` with `-C prefer-dynamic`** against the toolchain's
  `libstd-*.so`: trait objects across the boundary, generics, a
  `thread_local!` and `static mut` exported from the dylib, unwinding
  through it.
* **DWARF**: the counts from `llvm-dwarfdump --verify` matched LLD exactly
  in ld.lld mode, and were within 0.5% of GNU ld 2.44 in GNU mode. The
  extra entries come from GC differences in std's debuginfo.

## Observations (not counted)

* `QEMU internal SIGSEGV {code=MAPERR, addr=0x20}` appeared intermittently
  in hashbrown's multi-threaded tests (around `test_clone_from`). It hit
  outputs from bald (both modes) and from LLD 23 on aarch64, s390x and
  loongarch64, and did not reproduce on rerun. It is a qemu-user crash, not
  a link result.
* s390x: the outputs from LLD 23 segfault at startup with
  `--hash-style=sysv` and with `+crt-static` static-pie. LLD emits 4-byte
  `.hash` entries on s390x. Both bald personalities emit 8-byte entries
  and work, as does GNU ld 2.44. This is a bug in the reference, not in
  bald.
* `+crt-static` static-pie on riscv64, armv7 and ppc64le fails with every
  linker: the Ubuntu cross glibc packages have no `rcrt1.o`. `--icf=all`
  is refused by GNU ld 2.44 and accepted by bald in GNU mode. That is an
  extension, not a bug. riscv64 rejects `split-debuginfo=packed|unpacked`
  as unstable.
* bald's `--gc-sections` drops one unreferenced compiler-builtins function
  (`u128_div_rem`) that GNU ld keeps. This is layout only.
