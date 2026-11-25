//! Round-25 audit: relocatable output and `--emit-relocs`.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_libc::bald_as_ld;
use bald_test_support_base::elf_tools::readelf_stdout;

fn ok(command: &mut Command, what: &str) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what}: {}", String::from_utf8_lossy(&output.stderr));
}

/// `(type, symbol)` of every record in `.rela.text`.
fn text_records(image: &Path) -> Vec<(String, String)> {
    let dump = readelf_stdout(&["-rW"], image);
    let mut in_text = false;
    let mut records = Vec::new();
    for line in dump.lines() {
        if line.starts_with("Relocation section") {
            in_text = line.contains("'.rela.text'");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if in_text && fields.len() >= 3 && fields[2].starts_with("R_") {
            let symbol = fields.get(4).copied().unwrap_or("").to_string();
            records.push((fields[2].to_string(), symbol));
        }
    }
    records
}

/// Severity: wrong-output. Input: compiler-generated.
/// GNU ld rewrites the ppc64 `--emit-relocs` records of a TLS sequence it
/// optimizes so they describe the instructions it wrote: once a
/// general-dynamic access in an executable becomes local-exec, the
/// `GOT_TLSGD16_HA/LO` pair turns into `TPREL16_HA/LO`, and the marker and
/// the `__tls_get_addr` call (now an `addi`/`nop`) become `R_PPC64_NONE`.
/// bald performs the same code rewrite but keeps the original records, so
/// a `GOT_TLSGD16_HA` names a `nop`, a `GOT_TLSGD16_LO` names
/// `addis r3,r13,...` and an `R_PPC64_REL24` to `__tls_get_addr` names an
/// instruction that is no longer a call. Post-link tools that read
/// `--emit-relocs` (re-linkers, binary rewriters, call-graph extractors)
/// see a call to `__tls_get_addr` and GOT accesses that do not exist, and
/// re-applying the records corrupts the code. (Same for the initial-exec to
/// local-exec rewrite: `GOT_TPREL16_*` and `R_PPC64_TLS` survive at a `nop`
/// and an `addis`.) Found partially linking and relinking C++ objects with
/// TLS for ppc64le with `-Wl,--emit-relocs`. (LLD 23 also keeps the
/// original types; bald's GNU personality should match GNU ld here, as its
/// AArch64 path already rewrites relaxed TLS records.)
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
