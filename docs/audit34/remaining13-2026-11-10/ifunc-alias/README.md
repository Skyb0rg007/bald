> Raw audit artifacts referenced here are archived outside Git. See [archive retrieval](../../ARTIFACTS.md).

# IFUNCRUN 02/03 supplemental verification

The fresh debug and immutable optimized candidate 90d10e each pass all 40 comparisons in `candidate-debug-verification.json` and `candidate-optimized-verification.json`; the main-equivalent immutable baseline 3044 passes 27/40. These are additional scenarios for the existing two findings, not additional bug IDs.

The packet compares 32 i386 runtime/type cases against actual GNU ld 2.44 and LLD 23: each personality, four alias forms (defsym, defsym chain, script, script chain), four binding policies (plain, Bsymbolic, dynamic-list, Bsymbolic-functions). It also retains the LLD direct-native-address FUNC export boundary, s390/Loong static-PIE alias equality in both personalities, and s390 independent-IFUNC ranking in both object orders. GNU static-PIE rows use the accepted immutable bald GNU binary as the preservation control; LLD static-PIE/ranking rows use actual LLD 23.

The native-alias packet checks s390/Loong aliases declared by the compiler stay distinct even with an unused defsym alias activating unification. Both debug/optimized candidates and actual LLD exit zero, including GOT/data inequality and correct calls. The optimized receipt records the immutable executable hash.

The broader 20-case multiarch export-policy packet matches 16 cases. Its four s390/Loong direct-target/unreferenced-alias metadata differences are unchanged on the accepted baseline: native target FUNC, unreferenced alias IFUNC; actual LLD makes both FUNC. They are documented pre-existing controls and do not fail the two repaired runtime regressions.

`preservation-binding/results.json` records an unrelated historical structural test failure: both baseline and candidate emit byte-identical one-IRELATIVE GNU alias relocation tables. Actual GNU 2.44 RISC-V emits two redundant same-resolver records; actual GNU 2.44 AArch64 asserts in BFD on that fixture.

To rerun the main packet, copy this directory to a scratch directory. Source `/tmp/open53-env.sh`. Compile l.c and direct.c with clang --target=i686-linux-gnu -O1 -fPIC -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -c; m.c uses -fno-pie. Compile s390{m,d}.c and rank-{m,d}.c with --target=s390x-linux-gnu and -fPIE, the remaining options unchanged. Compile loong{m,d}.c with --target=loongarch64-linux-gnu and -fPIE. Create a scratch `ld` symlink to `/tmp/open53-optimized-candidate-98aa-bald` for the preservation controls. Run `python3 verify.py /absolute/path/to/candidate unique-prefix`. The helper writes images only inside that scratch directory and requires the configured i386 loader and QEMU emulators.

The IFUNC type is read using llvm-readelf, since GNU readelf displays type 10 as `<OS specific>` on some System-V-OSABI LLD images. Runtime assertions still require the exact expected exit status; there are no skips in this packet.
