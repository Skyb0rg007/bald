//! Round-27 audit: `--emit-relocs` records after linker code rewrites.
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

/// Compiles `x.c` (with `flags`) and `y.c` for ppc64le, links them into a
/// PIE with bald and `--emit-relocs`, runs it and returns its `.rela.text`.
fn ppc64_tls_link(x: &str, y: &str, flags: &[&str]) -> Option<Vec<(String, String)>> {
    let Some((gcc, qemu)) = gnu_and_qemu("powerpc64le-linux-gnu-gcc", &["qemu-ppc64le-static", "qemu-ppc64le"]) else {
        eprintln!("skipping: no powerpc64le cross toolchain or qemu");
        return None;
    };
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    std::fs::write(t.path("x.c"), x).unwrap();
    std::fs::write(t.path("y.c"), y).unwrap();
    for stem in ["x", "y"] {
        ok(
            Command::new(gcc)
                .args(["-O2", "-fPIC", "-c"])
                .args(flags)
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
    let run =
        Command::new(qemu).args(["-cpu", "power10", "-L", "/usr/powerpc64le-linux-gnu"]).arg(&exe).status().unwrap();
    assert!(run.success(), "the relaxed program itself must run");
    Some(text_records(&exe))
}

/// Severity: wrong-output. Input: compiler-generated.
/// GNU ld rewrites the ppc64 `--emit-relocs` records of a local-dynamic
/// sequence it relaxes to local-exec in an executable, as it does for
/// general-dynamic and initial-exec ones: `GOT_TLSLD16_HA` becomes
/// `R_PPC64_NONE`, `GOT_TLSLD16_LO` and the `TLSLD` marker become
/// `TPREL16_HA`/`TPREL16_LO`, and the `__tls_get_addr` call record becomes
/// `R_PPC64_NONE`. Repair 2e0001b9a taught bald the GD and IE rewrites only:
/// for an LD sequence it still writes `nop; addis r3,r13,..; nop` but keeps
/// `GOT_TLSLD16_HA` on the `nop`, `GOT_TLSLD16_LO` on the `addis` and an
/// `R_PPC64_REL24` to `__tls_get_addr` on the `nop` that replaced the call.
/// Call-graph extractors and binary rewriters reading the records see a
/// call and GOT accesses that do not exist, and re-applying them corrupts
/// the code. Found with a ppc64le PIE of C code using `static __thread`
/// variables (`-fPIC` gives the local-dynamic model) and
/// `-Wl,--emit-relocs`. (docs/compatibility.md still says retained TLS
/// records keep their input types; the GD/IE repair already changed that.)
#[test]
fn ppc64_emit_relocs_records_follow_the_local_dynamic_rewrite() {
    let Some(records) = ppc64_tls_link(
        "static __thread int t1 = 3;\nstatic __thread int t2 = 4;\n\
         __attribute__((noinline)) int f(void) { t1++; return t1 + t2; }\n\
         int main(void) { return f() == 8 ? 0 : 1; }\n",
        "int unused_y;\n",
        &["-ftls-model=local-dynamic"],
    ) else {
        return;
    };
    let stale: Vec<_> = records
        .iter()
        .filter(|(kind, symbol)| {
            kind.starts_with("R_PPC64_GOT_TLSLD16")
                || kind == "R_PPC64_TLSLD"
                || kind == "R_PPC64_REL24" && symbol.starts_with("__tls_get_addr")
        })
        .collect();
    assert!(
        stale.is_empty(),
        "records of the rewritten LD sequence must describe the local-exec code, as GNU ld's do \
         (NONE and TPREL16_HA/LO); stale: {stale:?}\nall: {records:?}"
    );
}

/// Severity: wrong-output. Input: compiler-generated.
/// For a power10 PC-relative general-dynamic access
/// (`pla r3,x@got@tlsgd@pcrel; bl __tls_get_addr@notoc(x@tlsgd)`) that an
/// executable relaxes to local-exec, GNU ld's `--emit-relocs` records are
/// `TPREL34` on the `paddi r3,r13,x@tprel` and `R_PPC64_NONE` on the `nop`
/// that replaced the call; nothing names the instruction after the call.
/// bald's new GD record rewrite (2e0001b9a) applies the TOC-form mapping to
/// the PC-relative `R_PPC64_TLSGD` marker and moves it to the next
/// instruction as `R_PPC64_TPREL16_LO` (for GD to IE, as `R_PPC64_TLS`),
/// which here is the caller's unrelated `addi r1,r1,32` stack adjustment.
/// Re-applying that record (what BOLT-like rewriters and relinkers do)
/// replaces the stack adjustment's immediate with the variable's offset.
/// Found linking C built with `-mcpu=power10 -fPIC` for ppc64le with
/// `-Wl,--emit-relocs`.
#[test]
fn ppc64_pcrel_tls_records_do_not_move_onto_the_instruction_after_the_call() {
    let Some(records) = ppc64_tls_link(
        "extern __thread int t1;\n\
         __attribute__((noinline)) int f(void) { return t1; }\n\
         int main(void) { return f() == 7 ? 0 : 1; }\n",
        "__thread int t1 = 7;\n",
        &["-mcpu=power10", "-ftls-model=global-dynamic"],
    ) else {
        return;
    };
    let misplaced: Vec<_> = records
        .iter()
        .filter(|(kind, symbol)| {
            symbol.starts_with("t1") && !matches!(kind.as_str(), "R_PPC64_TPREL34" | "R_PPC64_NONE")
        })
        .collect();
    assert!(
        records.iter().any(|(kind, symbol)| kind == "R_PPC64_TPREL34" && symbol.starts_with("t1")),
        "the local-exec paddi keeps a TPREL34 record for t1: {records:?}"
    );
    assert!(
        misplaced.is_empty(),
        "a relaxed PC-relative GD sequence has only TPREL34 and NONE records, as in GNU ld; \
         misplaced: {misplaced:?}\nall: {records:?}"
    );
}
