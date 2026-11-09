#![cfg(target_os = "linux")]
//! Audit 34, TLSRUN (round 11, strict criteria): a thread-local run-time
//! matrix. Models GD, LD, IE, LE and TLS descriptors (gnu2/desc, trad on
//! AArch64, local-dynamic through descriptors) by codegen (gcc and clang,
//! `-O0`/`-O2`, `-fPIC`/`-fPIE`/`-fno-pic`, `-ftls-model=*`, `-mcmodel=*`,
//! `-mtls-size=*`, `-fno-plt`, power10 PC-relative, Thumb, long calls) by
//! variable kind (`.tdata`, `.tbss`, 64- and 4096-byte alignment, large
//! arrays, a static archive member, a shared library's variable, an
//! executable's variable read by a library through IE, a dlopened
//! library's variables incl. static-TLS ones, TP/DTP offsets as data words,
//! interposition of a library's thread-local by the executable, C++
//! `thread_local` with dynamic initialisation and destructors) by output
//! (non-PIE, PIE, static, static PIE, shared, dlopen, `-r` then a final
//! link by each linker) on x86-64, i386, AArch64, ARM, RISC-V 64, ppc64le,
//! ppc64 (ELFv1), s390x, LoongArch64 and sparc64. Programs run four
//! threads under qemu-user with glibc 2.39 cross sysroots and compare with
//! GNU ld 2.44 and LLD 23.1.1. Each test here is a minimized divergence that
//! needs no sysroot.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn dynamic_relocations(&self, image: &str) -> String {
        let out = Command::new("llvm-readelf").args(["-rW"]).arg(self.path(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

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

/// Severity: wrong-output (run time: wrong thread-local bound). Category A.
///
/// Reference rule: `-Bsymbolic-functions` binds only function symbols
/// within the library; an exported thread-local stays preemptible, so its
/// `tls_index` and TP-offset GOT slots carry symbolic
/// `R_LARCH_TLS_DTPMOD64`/`DTPREL64`/`TPREL64` records naming it. GNU ld 2.44
/// (`elfnn-loongarch.c`) and LLD 23.1.1 both do this on LoongArch64 (bald's
/// own ld.lld mode too); only GNU ld 2.42 bound them locally, and 2.44 no
/// longer does.
///
/// Repro: `ld -shared -Bsymbolic-functions` of a library defining
/// `__thread int lt = 100` and reading it through GD and IE, with an
/// executable that defines its own `__thread int lt = 5` (C, clang -O2,
/// glibc 2.39, qemu-loongarch64): with GNU ld 2.44 or LLD 23 the library
/// reads the executable's `lt` (`lt=6/6/6`, `&lt` equal across modules,
/// in every thread); with bald's GNU mode the records are symbol-less, so
/// the library reads its own never-interposed copy (`lt=6/100/100`, two
/// different `&lt` in one thread). This test shows the symbol-less records.
///
/// Offending code: `crates/bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (`local_tls` lists `EM_LOONGARCH` with
/// PPC/PPC64/68K, the GNU ld 2.42 behaviour).
#[test]
fn a34_tlsrun_01_loongarch_gnu_bsymbolic_functions_keeps_exported_tls_preemptible() {
    if !have("llvm-mc") || !have("llvm-readelf") {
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
