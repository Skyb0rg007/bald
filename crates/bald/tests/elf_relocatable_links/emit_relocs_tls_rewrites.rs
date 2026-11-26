#![cfg(target_os = "linux")]

use std::process::Command;

use crate::support::{ok, text_records};
use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_libc::bald_as_ld;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

/// GNU ld rewrites the ppc64 `--emit-relocs` records of a TLS sequence it
/// optimizes so they describe the instructions it wrote: once a general-dynamic
/// access in an executable becomes local-exec, the `GOT_TLSGD16_HA/LO` pair
/// turns into `TPREL16_HA/LO`, and the marker and the `__tls_get_addr` call
/// (now an `addi`/`nop`) become `R_PPC64_NONE`. Post-link tools that read
/// `--emit-relocs` (re-linkers, binary rewriters, call-graph extractors) see a
/// call to `__tls_get_addr` and GOT accesses that do not exist, and re-applying
/// the records corrupts the code. (Same for the initial-exec to local-exec
/// rewrite: `GOT_TPREL16_*` and `R_PPC64_TLS` survive at a `nop` and an
/// `addis`.)
#[test]
fn ppc64_emit_relocs_records_follow_the_tls_rewrite() {
    let Some((gcc, qemu)) = gnu_and_qemu("powerpc64le-linux-gnu-gcc", &["qemu-ppc64le-static", "qemu-ppc64le"]) else {
        eprintln!("skipping: no powerpc64le cross toolchain or qemu");
        return;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    std::fs::write(t.path("x.c"), "extern __thread int t1;\nint main(void) { return t1 == 7 ? 0 : 1; }\n").unwrap();
    std::fs::write(t.path("y.c"), "__thread int t1 = 7;\n").unwrap();
    for model in ["global-dynamic", "initial-exec"] {
        for stem in ["x", "y"] {
            ok(
                Command::new(gcc)
                    .args(["-O2", "-fPIC", "-c"])
                    .arg(format!("-ftls-model={model}"))
                    .arg(t.path(&format!("{stem}.c")))
                    .arg("-o")
                    .arg(t.path(&format!("{stem}.o"))),
                "compile",
            );
        }
        let exe = t.path("e");
        ok(
            Command::new(gcc)
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}", bdir.display()))
                .args(["-pie", "-Wl,--emit-relocs"])
                .arg(t.path("x.o"))
                .arg(t.path("y.o"))
                .arg("-o")
                .arg(&exe),
            "bald link",
        );
        let run = Command::new(qemu).arg("-L").arg("/usr/powerpc64le-linux-gnu").arg(&exe).status().unwrap();
        assert!(run.success(), "the relaxed program itself must run");
        let records = text_records(&exe);
        let stale: Vec<_> = records
            .iter()
            .filter(|(kind, symbol)| {
                kind.starts_with("R_PPC64_GOT_TLSGD16")
                    || kind.starts_with("R_PPC64_GOT_TPREL16")
                    || kind == "R_PPC64_TLS"
                    || kind == "R_PPC64_TLSGD"
                    || kind == "R_PPC64_REL24" && symbol.starts_with("__tls_get_addr")
            })
            .collect();
        assert!(
            stale.is_empty(),
            "records of the rewritten GD sequence must describe the local-exec code, as GNU ld's do \
         (TPREL16_HA/LO and NONE); stale: {stale:?}\nall: {records:?}"
        );
        assert!(
            records.iter().any(|(kind, symbol)| kind == "R_PPC64_TPREL16_LO" && symbol.starts_with("t1")),
            "the local-exec low part keeps a TPREL16_LO record for t1: {records:?}"
        );
    }
}

const AARCH64_GD_CALL: &str = ".inst 0x90000000\n.reloc .-4, R_AARCH64_TLSGD_ADR_PAGE21, tv\n.inst 0x91000000\n\
    .reloc .-4, R_AARCH64_TLSGD_ADD_LO12_NC, tv\n.inst 0x94000000\n.reloc .-4, R_AARCH64_CALL26, __tls_get_addr\n\
    nop\nret\n";
const MRS_TPIDR_EL0: [u8; 4] = 0xd53b_d041_u32.to_le_bytes();

/// The `r_info`, addend and file bytes of the third `.rela.text` record
/// (the `__tls_get_addr` call) of `out`.
fn tls_call_record(t: &AsmLinks, executable: bool) -> (u64, u64, Option<[u8; 4]>) {
    let image = Image::read(&t.path("out"));
    let (info, _, addend) = image.rela_entries(".rela.text")[2];
    let offset = image.records(".rela.text")[2].offset;
    (info, addend, executable.then(|| image.bytes_at(offset, 4).try_into().unwrap()))
}

/// An AArch64 general-dynamic call relaxed to local-exec in a static
/// executable leaves an `R_AARCH64_NONE` `--emit-relocs` record at the `mrs`
/// the link wrote; a shared object keeps the `CALL26`.
#[test]
fn aarch64_emit_relocs_drop_the_relaxed_tls_call() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let source = format!(
        ".text\n.globl _start\n_start:\n{AARCH64_GD_CALL}.section .tdata,\"awT\",@progbits\n.globl tv\ntv: .word 5\n"
    );
    let obj = t.obj_for("tls", "aarch64-linux-gnu", &[], &source);
    let ld = t.bald("aarch64-linux-gnu-ld");
    for shared in [false, true] {
        t.link_ok(&ld, &["--emit-relocs", if shared { "-shared" } else { "-static" }, &obj]);
        let (info, addend, bytes) = tls_call_record(&t, !shared);
        if shared {
            assert_eq!(info & 0xffff_ffff, 283);
        } else {
            assert_eq!((info, addend, bytes), (0, 0, Some(MRS_TPIDR_EL0)));
        }
    }
}

/// The same holds for the initial-exec rewrite against a shared library's
/// TLS definition.
#[test]
fn aarch64_emit_relocs_drop_the_tls_call_relaxed_to_initial_exec() {
    if !have(&["clang"]) {
        return;
    }
    let t = AsmLinks::new();
    let ld = t.bald("aarch64-linux-gnu-ld");
    let provider = t.obj_for(
        "provider",
        "aarch64-linux-gnu",
        &[],
        ".section .tdata,\"awT\",@progbits\n.globl tv\n.type tv,%tls_object\ntv: .word 5\n",
    );
    t.link_to_ok(&ld, "libtls.so", &["-shared", &provider], false);
    let source = format!(".type tv,%tls_object\n.text\n.globl _start\n_start:\n{AARCH64_GD_CALL}");
    let caller = t.obj_for("caller", "aarch64-linux-gnu", &[], &source);
    t.link_ok(&ld, &["--emit-relocs", &caller, "libtls.so"]);
    assert_eq!(tls_call_record(&t, true), (0, 0, Some(MRS_TPIDR_EL0)));
}
