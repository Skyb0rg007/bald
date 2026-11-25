#![cfg(target_os = "linux")]

use bald_test_support_base::elf_tools::available;

use crate::support::Case;

/// A LoongArch64 library whose exported thread-local `lt` (initialised to
/// 100) is read through general-dynamic (`get_gd`) and initial-exec
/// (`get_ie`) sequences.
const LOONGARCH_EXPORTED_TLS: &str = "\
\t.text
\t.globl\tget_gd
\t.type\tget_gd, @function
get_gd:
\tpcalau12i\t$a0, %gd_pc_hi20(lt)
\taddi.d\t$a0, $a0, %got_pc_lo12(lt)
\tret
\t.globl\tget_ie
\t.type\tget_ie, @function
get_ie:
\tpcalau12i\t$a0, %ie_pc_hi20(lt)
\tld.d\t$a0, $a0, %ie_pc_lo12(lt)
\tret
\t.section\t.tdata,\"awT\",@progbits
\t.globl\tlt
\t.type\tlt, @tls_object
\t.size\tlt, 4
lt:\t.word\t100
";

/// `-Bsymbolic-functions` binds only function symbols within the library; an
/// exported thread-local stays preemptible, so its `tls_index` and TP-offset
/// GOT slots carry symbolic `R_LARCH_TLS_DTPMOD64`/`DTPREL64`/`TPREL64`
/// records naming it. GNU ld 2.44 (`elfnn-loongarch.c`) and LLD 23.1.1 both
/// do this on LoongArch64 (bald's own ld.lld mode too); only GNU ld 2.42
/// bound them locally, and 2.44 no longer does.
#[test]
fn a34_tlsrun_01_loongarch_gnu_bsymbolic_functions_keeps_exported_tls_preemptible() {
    if !available("llvm-mc") || !available("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm("loongarch64-linux-gnu", "lib", LOONGARCH_EXPORTED_TLS);
    // bald's ld.lld mode agrees with LLD 23 and GNU ld 2.44.
    case.link("ld.lld", &["-shared", "-Bsymbolic-functions", "-o", "lld.so", &obj]);
    let lld = case.dynamic_relocations("lld.so");
    assert!(lld.contains("R_LARCH_TLS_DTPMOD64") && lld.contains("lt + 0"), "{lld}");
    case.link("ld", &["-shared", "-Bsymbolic-functions", "-o", "gnu.so", &obj]);
    let gnu = case.dynamic_relocations("gnu.so");
    for kind in ["R_LARCH_TLS_DTPMOD64", "R_LARCH_TLS_TPREL64"] {
        let named = gnu.lines().any(|line| line.contains(kind) && line.contains(" lt + 0"));
        assert!(
            named,
            "GNU-mode -Bsymbolic-functions bound the exported thread-local `lt` locally ({kind} without a symbol), \
             so an executable's interposing `lt` is ignored by the library:\n{gnu}"
        );
    }
}
