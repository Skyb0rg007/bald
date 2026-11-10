# Audit 34: PERUN (PE/COFF programs that run differently)

Round 10 strict criteria. Every entry shows its impact under wine 9.0
(x86-64 and WoW64 i386) or with the loader rule the image breaks.

| ID | Title | Category | Location | Test | Status |
|----|-------|----------|----------|------|--------|
| A34-PERUN-01 | GNU personality, section alignment below a page: `.bss` header gets PointerToRawData 0 although bald keeps every other section's file offset equal to its RVA; the flat-mapping loader rule (wine `map_image_into_view`, ReactOS `PeFmtCreateSection`) rejects the image ("Bad EXE format"), patching the header to the RVA makes it load | C (loader refuses) | crates/bald-pe-image-layout/src/layout.rs (`file_off = 0` for raw-size-0 sections), crates/bald-pe-write-headers/src/lib.rs (encodes 0) | crates/bald/tests/audit34_perun.rs::gnu_pe_sub_page_alignment_bss_header_keeps_flat_mapping | fixed (baseline failed; candidate 82588e4b4231 regression passes) |

GNU ld 2.41.90 and LLD 23 also write unloadable images for PERUN-01's
command line (their file offsets fall behind the RVAs after `.bss`), so
this is a loader-rule failure of bald's own direct-mapping layout, not a
divergence from a working reference image.

## Method

A harness built each program with GCC 13 (MinGW-w64 11) and clang 18 for
`x86_64-w64-mingw32` and `i686-w64-mingw32`. It linked each one with bald as
`ld.lld` and as GNU `ld`, with LLD 23 `ld.lld`, and with MinGW GNU ld
2.41.90. GCC links reused GCC's own `collect2` command line with the linker
swapped. Freestanding `clang --target=*-pc-windows-msvc` programs were
linked with bald as `lld-link` and with LLD 23 `lld-link`. Their imports
came from `llvm-dlltool` import libraries for `msvcrt.dll` and
`kernel32.dll`, and they used a hand-written TLS directory, delay-load
helper and `_load_config_used`. Every image ran under wine; stdout and the
exit codes were compared. Wine relocates `/DYNAMICBASE` DLLs, and the
executables were forced to relocate with `/base`, so base relocations were
exercised throughout.

## Areas compared and found clean

* Auto-import and pseudo-relocations: 32- and 64-bit fields, offsets into
  imported arrays and structs, `-mcmodel=small` PC-relative fields with a
  nearby DLL, `const` pointers in `.rdata`, i686 `-O0` absolute fields in
  `.text`, DLLs that auto-import from other DLLs, and direct DLL linking.
* TLS: static TLS, TLS callbacks in the executable and in DLLs, `aligned(64)`
  and `aligned(128)` variables, emutls, MSVC-style `__declspec(thread)` with
  `__tls_array` on i686, and TLS in a DLL loaded with `LoadLibrary`.
* Exceptions: MSVC-mode SEH (`__try`/`__except`/`__finally`) on x64 and
  i386; clang MinGW SEH; MSVC C++ EH against wine's `msvcrt`; GCC/clang
  C++ exceptions across DLLs, `-static-libgcc`/`-static-libstdc++`,
  `-static`, and hot/cold split functions. `.pdata` stayed sorted in every
  image.
* Initialisation: constructors and destructors, `init_priority`,
  `atexit` in DLLs, `.CRT$XC*`/`.CRT$XI*` ordering across objects,
  `init_seg(lib)`, inline and template static initializers with `/opt:ref`
  and associative COMDATs.
* DLL interfaces: forwarders, `NONAME` ordinal imports through linker and
  dlltool/llvm-dlltool import libraries, `DATA` exports, executables that
  export to their DLLs, export names with high bytes (the name table stays
  sorted), stdcall and fastcall, and `--wrap` of imported functions.
* Delay-load: `/delayload` with float, 64-bit and stack arguments through
  a helper that clobbers XMM registers; `/delay:unload`, `/delay:nobind`,
  ordinals.
* Folding and GC: `/opt:ref,icf`, `safeicf`, `icf=N`, `lldtailmerge`
  (function-pointer identity matches LLD), `--gc-sections` over C++/TLS/ctor
  programs, `--icf=all/safe` in MinGW mode.
* Weak symbols, COMDAT `largest`/`same_size`/`discard` selection, a
  bigobj object (102k sections), LTO (clang), `/order`, `/merge`,
  `/section`, `/fixed`, `/align`, `/filealign`, `/stack`, `--stack`,
  GNU `-T` with the default script and a modified one (custom
  `KEEP(SORT())` sets, `LONG`, `PROVIDE`, `. = . + n`), load configuration
  and SafeSEH handler tables (the same handlers as LLD).

## Not filed

* `-r` on PE inputs is refused; this is documented (docs/compatibility.md).
* With clang-built TLS, GNU ld 2.41.90's images crash under wine. bald's
  GNU personality images run, even with GNU's own default script.
* bald's GNU personality auto-export adds `.refptr.*` and i386
  `_head_<dll>` symbols that GNU 2.41.90 leaves out. These are extra
  export-table names with no run-time effect.
* `/base` above 4 GiB on i386 is refused; LLD truncates it.
* `/merge:.tls=.data` breaks the TLS template under both linkers.
