# RAD’s Windows linker tests on Linux

Build Bald with a MinGW-w64 x64 linker on PATH. The PE fixtures use native objects, so this build can omit the LLVM LTO adapter.

```sh
rustup target add x86_64-pc-windows-gnu
cargo build --profile ci-test --target x86_64-pc-windows-gnu --locked -p bald-pe --no-default-features
```

Use a clean RAD checkout at the commit pinned in `scripts/difftest-rad-testsuite.py`, put the Windows torture runner built from that commit in its `build/torture.exe`, and use the same build’s `radlink.exe` as the reference. Keep RAD’s `src` directory layout when building torture. Its compiler uses the first `src/` in each test’s source path to identify the suite. The historical MinGW cross-build records the Clang and GCC invocations, the supplemental RIO header and the case alias for `Shlobj.h`. [Cross-build record](https://github.com/kevinheavey/bald/blob/e80a879ec02e6d337ccc1aef5d33d572f71bad18/scripts/results/rad-testsuite/wine/build.json.gz)

Run from Bald’s checkout with Linux paths for file arguments. Wine’s standard Z drive must map the host root. The Windows compilers and CRT must target x64. Dedicated output directories keep Wine results independent of native Linux expectations.

```sh
python3 scripts/difftest-rad-wine.py "$work" --source "$rad" \
  --reference "$radlink" --cl "$cl" --clang "$clang" \
  --lib-dir "$vc_lib" --lib-dir "$ucrt_lib" --lib-dir "$um_lib" --report-only
```

Use repeated `--test` arguments for a subset. The report contains both linkers’ outcomes, their binary hashes and the compiler configuration. The pass list contains only cases that exercised both linkers and passed the original assertions on both sides.

To check the three newly shared passes, replace `--report-only` with `--expect scripts/expectations/rad-testsuite/compiler-runtime-passes-wine.txt`. A focused run can also pass `--test delay_import_user32 --test icf_cpp_multihop_functions_do_not_fold --test icf_llvm_addrsig_external_symbol`.

## Compiler and library setup used for the Linux survey

* Wine 10 ran the Windows executables. LLVM-MinGW’s Windows x64 UCRT distribution supplied Clang 23.1.7. Copy `bin/clang-23.exe` beside itself as `clang-cl.exe` for the CL-compatible driver and set `CL=--target=x86_64-pc-windows-msvc`. Pass the original `clang-23.exe` as `--clang`. Keep the distribution’s resource headers under `lib/clang/23/include`. [LLVM-MinGW release](https://github.com/mstorsjo/llvm-mingw/releases/tag/20261202)
* The SDK headers and x64 libraries came from Microsoft.Windows.SDK.CPP and Microsoft.Windows.SDK.CPP.x64, version 10.0.26100.4948. The Windows SDK includes `kernel32.lib`, `user32.lib` and UCRT libraries. [Headers](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP/10.0.26100.4948) · [Libraries](https://www.nuget.org/packages/Microsoft.Windows.SDK.CPP.x64/10.0.26100.4948)
* VC-LTL 4.1.3 supplied the VS2019-compatible CRT and headers. Use its 14.29.30037 x64 Vista libraries, Advanced mode and 10.0.19041.0 UCRT overrides. For the fixtures that name `libcmt.lib` directly, package it with the companion `vc.lib`, which provides the x64 guard dispatcher. [VC-LTL distribution](https://github.com/Chuyu-Team/VC-LTL/releases/tag/v4.1.3)
* MinGW-w64 12 supplied the delay-load helper and the old-names import archive. Build the helper from the three original CRT sources. Freestanding compilation keeps its internal string routines self-contained. [MinGW-w64 CRT](https://github.com/mingw-w64/mingw-w64/tree/v12.0.0/mingw-w64-crt/misc)

With `VCLTL`, `MINGW_SYSROOT`, and `MINGW_SRC` pointing at the unpacked toolchains, build the two archives in a fresh library directory.

```sh
vc="$VCLTL/VC/14.29.30037/lib/x64"
llvm-lib /out:libcmt.lib "$vc/Vista/libcmt.lib" "$vc/vc.lib"
for unit in delayimp delay-f delay-n; do
  clang --target=x86_64-w64-windows-gnu --sysroot="$MINGW_SYSROOT" \
    -O2 -ffreestanding -c "$MINGW_SRC/mingw-w64-crt/misc/$unit.c" -o "$unit.obj"
done
llvm-lib /out:delayimp.lib delayimp.obj delay-f.obj delay-n.obj
cp "$MINGW_SYSROOT/lib/libmoldname.a" oldnames.lib
```

Pass this directory first in the library search order, followed by VC-LTL’s `lib/x64/Vista`, its `Advanced` subdirectory, `$vc`, `$vc/Vista`, VC-LTL’s `ucrt/10.0.19041.0/lib/x64`, then the SDK’s x64 UM and UCRT directories. Set Windows `INCLUDE` to a semicolon-separated list of guest paths for VC-LTL’s `config/Mode/Advanced`, `config/Vista`, `ucrt/10.0.19041.0` and `VC/14.29.30037/include`, followed by the SDK’s UCRT, shared and UM headers.

## Results for the nine previously dependency-blocked cases

| Upstream case | Bald | RAD | Observation |
| --- | --- | --- | --- |
| `delay_import_user32` | PASS | PASS | Both linkers produced the delay-loaded User32 image. The upstream case checks link success. |
| `icf_cpp_multihop_functions_do_not_fold` | PASS | PASS | Both preserved the distinct function addresses checked by the fixture. |
| `icf_llvm_addrsig_external_symbol` | PASS | PASS | Both linked the Clang objects with the address-significant external symbol. |
| `icf_cpp_identical_functions_fold` | PASS | FAIL | RAD emitted distinct addresses for the Clang-CL objects. |
| `import_export` | PASS | FAIL | RAD rejected a directive section in VC-LTL’s CRT. |
| `delay_import` | FAIL | FAIL | Bald linked both DLLs and the executable. The assertion for a nonzero bound delay-import table offset failed. RAD rejected a VC-LTL CRT directive section at the first DLL link. |
| `icf_llvm_addrsig` | FAIL | FAIL | Bald’s executable returned 0 where RAD’s test requires 1. The RAD link failed on a VC-LTL CRT directive section. |
| `infer_asan` | FAIL | FAIL | Bald could not resolve the ASan runtime symbol `__asan_shadow_memory_dynamic_address`. RAD rejected a VC-LTL CRT directive section. |
| `determ_test` | FAIL | FAIL | Bald rejected `/rad_workers` when linking the compiled test object. RAD rejected a VC-LTL CRT directive section. |

## Independent replay of the failures

On the recorded toolchain, 48 of 137 cases reported FAIL for Bald. Replaying those 48 with Windows LLD 23.1.7 produced 47 FAIL and one UNTESTED. RAD’s runner returns early for LLD in `def_file_full`. A separate replay of its original inputs confirmed that LLD also rejects the `SECTIONS` directive. One other case, `ms_link_icfs_identical_comdats`, recorded zero selected-linker invocations on both sides because its required MSVC `link.exe` was unavailable.

In the initial replay of `debug_p_and_debug_t_in_obj`, Bald rejected an object carrying both `.debug$P` and `.debug$T`. Bald now selects the precompiled-header type stream in either section order. Bald and LLD link the fixture and emit the same pointer type in the PDB. RAD discards both streams and emits a warning that its test checks verbatim, so this case still reports FAIL at the warning assertion.

### Five cases that passed in the archived Wine survey

| Cases | Observation on current Bald and LLD |
| --- | --- |
| `communal_var_vs_regular`, `communal_var_vs_regular_comdat` | Both select the initialized `test` definition in both input orders. With the common object first, both retain one trailing zero byte in the virtual extent of `.data`. RAD requires exactly four bytes in both orders. |
| `weak_vs_common` | Both emit two zero-initialized bytes in `.data` with zero raw size. RAD emits a separate `.bss`. |
| `icf_comdat_symlink_chain` | Both write distinct function addresses to the output address table. RAD folds them to the same address. |
| `reloc_against_removed_comdat` | Both reject the relocation against the local symbol `STATIC` in the discarded COMDAT. RAD accepts it. |

### Four remaining compiler and runtime cases

* For `delay_import`, replaying all three links with LLD’s equivalent `/timestamp` option succeeds. Both Bald and LLD produce import address tables for both DLLs and leave both the bound-table and unload-table RVAs zero. RAD’s fixture requires nonzero RVAs.
* For `icf_llvm_addrsig`, the same Clang object linked with Bald and LLD returns 0 with `/opt:icf`, 1 with `/opt:safeicf`, and 1 with `/opt:noicf`. The fixture expects the address-sensitive result with plain `/opt:icf`.
* For `infer_asan`, compilation succeeds. The object names the CRT and old-names libraries but has unresolved ASan references. Both Bald and LLD fail the original link. The program never reaches the sanitizer-output check.
* For `determ_test`, Bald rejects `/rad_workers` at the first link. Additional RAD-specific options appear in the fixture. Neither the initial image/PDB comparison nor the repeated-link comparison has established a Bald determinism defect.

For the affected RAD reference links, VC-LTL's `_seh_filter_exe.obj` and `_seh_filter_dll.obj` contain a zero-length `.drectve` section. The pinned RAD parser requires at least three bytes there. This explains the early reference failures with this CRT.
