#![cfg(target_os = "linux")]
//! Round-32 audit: unusual-but-real ELF input features (compressed sections,
//! `-b binary`, split-stack, LLVM-specific section types, extended numbering).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn reference_gnu_ld() -> Option<PathBuf> {
    let path = std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from);
    path.exists().then_some(path)
}

fn link_dir(dir: &Path, name: &str, target: &Path) -> PathBuf {
    let sub = dir.join(name);
    std::fs::create_dir_all(&sub).expect("linker dir");
    std::os::unix::fs::symlink(target, sub.join("ld")).expect("symlink ld");
    sub
}

/// Severity: wrong-output. Input: compiler-generated.
/// GNU ld 2.44 never garbage-collects sections of non-ELF inputs: BFD's
/// `elf_gc_sweep` skips every input bfd whose flavour is not ELF, so a
/// `-b binary` blob given directly to a `--gc-sections` link stays in the
/// image (its `.data` and the `_binary_<name>_start/_end/_size` symbols)
/// even when no code references it — the usual way to embed a payload,
/// licence text or resource that is located at run time by scanning the
/// executable for a marker. bald's GNU personality turns the blob into a
/// synthetic ELF object and collects it like any unreferenced `.data`, so
/// the payload bytes and its symbols are gone: the program below that looks
/// for its payload in `/proc/self/exe` prints `found` with GNU ld and
/// `missing` with bald. (ld.lld collects such blobs, and bald's ld.lld
/// personality matches it; only the GNU personality is affected.)
#[test]
fn gnu_gc_sections_keeps_unreferenced_binary_format_inputs() {
    if !tools(&["gcc", "nm"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    std::fs::write(dir.join("payload.bin"), b"@@PAYLOAD-MARKER@@ embedded installer data\n").expect("write payload");
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\n#include <string.h>\n\
         int main(void) {\n\
           static char buf[1 << 20]; char marker[32];\n\
           strcpy(marker, \"@@PAYLOAD\"); strcat(marker, \"-MARKER@@\");\n\
           FILE *f = fopen(\"/proc/self/exe\", \"rb\"); if (!f) return 2;\n\
           size_t n = fread(buf, 1, sizeof buf, f); fclose(f);\n\
           size_t m = strlen(marker);\n\
           for (size_t i = 0; i + m <= n; i++) if (!memcmp(buf + i, marker, m)) { puts(\"found\"); return 0; }\n\
           puts(\"missing\"); return 0;\n\
         }\n",
    )
    .expect("write main.c");
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c"]), "gcc main.c");
    let ref_dir = link_dir(dir, "ref", &reference);
    let bald_dir = link_dir(dir, "bald", &bald_executable());

    let build = |ld_dir: &Path, out: &str, partial: bool| -> (String, String) {
        run_ok(
            Command::new("gcc")
                .current_dir(dir)
                .env("BALD_CACHE", "0")
                .arg(format!("-B{}", ld_dir.display()))
                .args(["main.o", "-Wl,--gc-sections"])
                .args(if partial {
                    vec![format!("{out}.o")]
                } else {
                    vec!["-Wl,-b,binary,payload.bin,-b,default".into()]
                })
                .args(["-o", out]),
            out,
        );
        let run = run_ok(Command::new(dir.join(out)).current_dir(dir), "run");
        let nm = run_ok(Command::new("nm").arg(dir.join(out)), "nm");
        let mut syms: Vec<String> = String::from_utf8_lossy(&nm.stdout)
            .lines()
            .filter_map(|l| l.split_whitespace().last())
            .filter(|s| s.starts_with("_binary_payload_bin"))
            .map(str::to_owned)
            .collect();
        syms.sort();
        (String::from_utf8_lossy(&run.stdout).trim().to_owned(), syms.join(" "))
    };
    let (ref_run, ref_syms) = build(&ref_dir, "ref.out", false);
    assert_eq!(ref_run, "found", "GNU ld keeps the -b binary payload under --gc-sections");
    let (bald_run, bald_syms) = build(&bald_dir, "bald.out", false);
    assert_eq!(
        (bald_run.as_str(), bald_syms.as_str()),
        (ref_run.as_str(), ref_syms.as_str()),
        "bald GNU mode must keep an unreferenced -b binary input under --gc-sections as GNU ld does"
    );
    let mut partials = Vec::new();
    for (linker, out) in [(&ref_dir, "ref-partial.out"), (&bald_dir, "bald-partial.out")] {
        run_ok(
            Command::new(linker.join("ld")).current_dir(dir).args([
                "-r",
                "-b",
                "binary",
                "payload.bin",
                "-o",
                &format!("{out}.o"),
            ]),
            "partial binary input",
        );
        partials.push(build(linker, out, true));
    }
    assert_eq!(partials[0].0, "missing", "a partial link turns the blob into collectable ELF data");
    assert_eq!(partials[1], partials[0], "binary provenance must not turn into persistent ELF retention flags");
}
