# Audit 34 — REALWORLD (real programs linked with bald and run)

No new distinct bugs were confirmed in this area. No regression tests were
added.

## Method

Each program was linked three times from the same objects: with bald, with
LLD 23 (`target/reference-lld/*/ld.lld`) and with GNU ld (2.42 native,
2.41.90 MinGW, the cross binutils for AArch64 and RISC-V). The outputs were
run and their stdout, stderr and exit status compared. Where the program
symbolizes itself (Rust backtraces) or a debugger reads it (gdb,
addr2line), that output was compared too. Linker drivers were clang
`--ld-path`, gcc `-B` (verified with `-Wl,--version`), or a replay of
collect2's command line for MinGW, whose driver ignores `-B`.

## Coverage

* **bald linking bald.** The workspace's `bald` binary (1,237 linker
  arguments, ~370 MB) was relinked with bald in both personalities. Variants:
  default, `-no-pie`, `-z pack-relative-relocs`, `--hash-style=both
  --build-id=sha1`, `-z separate-code -O1`, `--emit-relocs`, and
  `--icf=all -z keep-text-section-prefix` (ld.lld personality). Each
  self-linked bald linked a hello-world byte-identically to the reference
  bald. The `audit34_{layout,elfdyn,reloc,relocpack,elfrel,debug,lto}` test
  binaries passed and failed the same tests when run against it
  (`CARGO_BIN_EXE_bald`). Two `bald-args` integration test binaries linked
  by bald passed.
* **Rust (rustc 1.99).** A program using panics/`catch_unwind`, threads,
  TLS, HashMap and `Backtrace` was built at `-O0`/`-O2`, `-C lto=fat`,
  `split-debuginfo=unpacked|packed`, `+crt-static` (also with
  `relocation-model=static` and `pic`), `-C prefer-dynamic`,
  `-C code-model=large`, `-C link-dead-code`, `pack-relative-relocs`, and
  `--icf=all` in the ld.lld personality. Also built: a cdylib loaded with
  `dlopen` from C (cross-thread TLS, panics), a staticlib linked into C
  (dynamic, `--gc-sections`, `-static`), AArch64 under qemu (including
  LTO and crt-static), and nightly `-Zsanitizer=address|leak`. Backtrace
  file:line output and per-symbol `addr2line -i` agreed.
* **C++ (g++ 13 / clang 18).** A shared library plus executable used
  exceptions across the DSO boundary, RTTI, `dynamic_cast`, weak and
  protected symbols, interposition, `thread_local` with constructors,
  init priorities, `std::regex`, threads and `dlopen`. Variants: `-O0`/`-O2`,
  gcc and clang `-flto` (fat and slim; clang thin), `-ffunction-sections
  --gc-sections`, `-fno-pie -no-pie`, `-static`, `-static-pie`,
  `-gsplit-dwarf`, `pack-relative-relocs`, `--hash-style=sysv`,
  `-static-libstdc++`, `-fno-plt`, `-z lazy`, `--compress-debug-sections`,
  CET, `-mtls-dialect=gnu2`, `-Bsymbolic-functions`, `--icf=all|safe`,
  `--gdb-index`, `--sort-section`, page-size, separate-code, norelro,
  execstack, `-Ttext-segment`, `new-dtags`, `-z text` and more. The same
  ran on AArch64 (desc TLS, BTI/PAC with `-z force-bti`) and RISC-V
  (relaxation on and off, Zba/Zbb, medany, static, static-pie) under qemu.
  `libstdc++.a` was relinked whole-archive into a shared `libstdc++.so.6`
  that the test program then used. valgrind was clean.
* **Sanitizers and instrumentation (clang).** ASan (static and shared
  runtime), TSan, UBSan, MSan, LSan, SafeStack, XRay (instrumentation map
  extracted identically), `-fprofile-instr-generate` (llvm-cov report
  identical) and `--coverage`.
* **LLVM 18 static link** (`perf/workloads/llvm-driver.cpp`, ~1,300 archive
  members). It was linked default, `--gc-sections`, `-static`,
  `pack-relative-relocs` and `--icf=all`, then used to compile 22 real `.ll`
  files (mimalloc sources and the C++ test). The assembly it printed was
  identical. Also tested: `ld -r --whole-archive` of LLVMSupport, Demangle
  and Core, then a final link by bald or GNU ld; cached relinks after
  source edits matched cold links byte for byte; output was the same with
  any thread count, output name or working directory; hard links to an
  old output were preserved; relinking an executable while it ran was
  safe.
* **Go 1.24 with cgo, external linking.** A program, `-buildmode=pie`,
  `c-shared` and `c-archive` (from a threaded C host), `plugin`, `-static`
  and `-static-pie`. The standard library tests of `os`, `os/user`,
  `os/signal`, `net`, `syscall`, `crypto/x509`, `debug/elf`, `time`,
  `sync`, `runtime/cgo` and the `-race` builds of `sync` and `os/user`
  gave the same pass/fail lists with all three linkers.
* **MinGW PE under wine (x86-64 and i686).** A C++ DLL plus executable used
  auto-imported data (pseudo-relocations), exceptions across the DLL, TLS
  with `CreateThread`, init priorities, `--gc-sections`, `-static`,
  `--export-all-symbols`, `--dynamicbase`/`--high-entropy-va`,
  `--large-address-aware`, fat LTO, `-mwindows` and `--image-base`. The
  output matched GNU ld. On i686, LLD 23 fails the link
  (`_ZSt21ios_base_library_initv`) where bald and GNU ld succeed.
* **Scale.** Generated objects with 20k–80k function sections linked in
  linear time. Bss over 2 GiB worked with `-mcmodel=medium|large` (PIE,
  no-PIE, static, static-pie). A small-model overflow was rejected, as LLD
  and GNU ld reject it.

## Divergences seen and judged not to be bugs

* With `--icf=all`, `.symtab` omits the symbols defined in folded sections:
  11.7k names in the LLVM link. LLD 23 keeps them at the surviving copy's
  address. This is documented in `docs/compatibility.md` ("As in Mold"), and
  `.dynsym` keeps exported names.
* bald's `--gdb-index` lists `.debug_types` units in the TU table. LLD 23
  leaves the table empty. gdb 15 reads bald's index correctly but hits an
  internal error on LLD's for the same `-fdebug-types-section` program.
* Some names differ only in which alias of an address is chosen, for
  example `__libc_start_main_impl` versus `__libc_start_main` in static
  backtraces, and some `.symtab` sizes differ. Program behaviour is the
  same.
