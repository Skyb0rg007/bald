use super::*;

#[test]
fn shared_gc_keeps_exported_definitions_live() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    bald_shared_lib(
        &t,
        "libkeep.so",
        "keep.c",
        "int kept_export(void) { return 42; }\n",
        &["-ffunction-sections", "-Wl,--gc-sections"],
    );
    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        "int kept_export(void); int main(void) { return kept_export(); }\n",
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.path("m.out");
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lkeep"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn shared_library_exports_are_interposable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // Default ELF semantics: LD_PRELOAD definitions win even for the
    // library's own references to its exports (call via PLT, data via GOT).
    assert_eq!(interposition_outcome(&[]), (20, 70));
}

#[test]
fn bsymbolic_binds_intra_library_references_directly() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // -Bsymbolic: internal references ignore the interposer entirely.
    assert_eq!(interposition_outcome(&["-Wl,-Bsymbolic"]), (20, 20));
}

#[test]
fn bsymbolic_functions_binds_only_functions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    // -Bsymbolic-functions: the internal call stays direct (hook() == 1),
    // the data reference remains interposable (tunable == 20).
    assert_eq!(
        interposition_outcome(&["-Wl,-Bsymbolic-functions"]),
        (20, 30)
    );
}
