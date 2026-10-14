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
    let res = run_against(&t, &mainsrc, "keep");
    assert_eq!(
        res.status.code(),
        Some(42),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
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

/// What an executable exports because a shared library names it goes
/// through the version script like any export, as in lld: its node
/// versions the name, so the library's own `foo@LV` is not interposed, and
/// `local:` keeps it out. A definition --exclude-libs hid is refused.
#[test]
fn executable_exports_for_shared_libraries_follow_the_version_script() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !Path::new(interpreter).exists() {
        eprintln!("skipping: x86-64 ELF interpreter not available");
        return;
    }
    let mut lib = TestDir::new();
    let script = lib.path("l.map");
    std::fs::write(&script, "LV { global: foo; lf; local: *; };\n").unwrap();
    lib.compile(
        "l.s",
        ".text\n.globl foo\n.type foo,@function\nfoo:\n mov $100, %eax\n ret\n\
         .globl lf\n.type lf,@function\nlf:\n jmp foo@PLT\n",
        &[],
    );
    let library = lib.link_ok(&["-shared", &format!("--version-script={}", script.display())]);
    let library = library.display().to_string();
    let main = ".text\n.globl _start\n_start:\n call lf@PLT\n mov %eax, %edi\n mov $60, %eax\n \
                syscall\n.globl foo\n.type foo,@function\nfoo:\n mov $1, %eax\n ret\n";
    let mut t = TestDir::new();
    let script = t.path("v.map");
    std::fs::write(&script, "V1 { global: foo; local: *; };\n").unwrap();
    let script = format!("--version-script={}", script.display());
    t.compile("main.s", main, &[]);
    let exe = t.link_ok(&["-dynamic-linker", interpreter, &script, &library]);
    assert!(readelf_stdout(&["--dyn-syms", "-W"], &exe).contains(" foo@@V1"));
    assert_eq!(run(&exe).status.code(), Some(100));

    std::fs::write(t.path("v.map"), "{ global: _start; local: *; };\n").unwrap();
    let exe = t.link_ok(&["-dynamic-linker", interpreter, &script, &library]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    assert!(!dynsyms.contains(" foo"), "{dynsyms}");

    let mut lib = TestDir::new();
    lib.compile(
        "u.s",
        ".text\n.globl lf\n.type lf,@function\nlf:\n jmp foo@PLT\n",
        &[],
    );
    let library = lib.link_ok(&["-shared"]).display().to_string();
    // A `.symver` default stays exported whatever `local:` another node
    // has, here too, even when an object names it plainly.
    let mut v = TestDir::new();
    let script = v.path("v.map");
    std::fs::write(&script, "V1 { global: _start; local: *; };\nV2 { };\n").unwrap();
    v.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call lf@PLT\n mov %eax, %edi\n mov $60, %eax\n syscall\n\
         .globl g\ng:\n jmp foo\n.globl foo_v2\n.type foo_v2,@function\nfoo_v2:\n mov $2, %eax\n \
         ret\n.symver foo_v2,foo@@V2\n",
        &[],
    );
    let script = format!("--version-script={}", script.display());
    let exe = v.link_ok(&["-dynamic-linker", interpreter, &script, &library]);
    assert!(readelf_stdout(&["--dyn-syms", "-W"], &exe).contains(" foo@@V2"));
    assert_eq!(run(&exe).status.code(), Some(2));
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call lf@PLT\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let member = t.obj(
        "foo.s",
        ".text\n.globl foo\n.type foo,@function\nfoo:\n mov $1, %eax\n ret\n",
        &[],
    );
    t.archive("libfoo.a", &[&member], "rcs");
    let (_, out) = t.link(&[
        "-dynamic-linker",
        interpreter,
        "--exclude-libs=ALL",
        "-u",
        "foo",
        &library,
    ]);
    assert!(
        !out.status.success(),
        "linked an excluded foo a library needs"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("non-exported symbol 'foo'"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, out) = t.link(&[
        "-dynamic-linker",
        interpreter,
        "--exclude-libs=ALL",
        "--allow-shlib-undefined",
        "-u",
        "foo",
        &library,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// --exclude-libs hides a COMMON an excluded member declares as it hides
/// any definition: a shared library does not export it, and an
/// executable refuses a shared library's reference to it (lld and GNU ld).
#[test]
fn exclude_libs_hides_common_symbols() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !Path::new(interpreter).exists() {
        eprintln!("skipping: x86-64 ELF interpreter not available");
        return;
    }
    let mut lib = TestDir::new();
    lib.compile(
        "u.s",
        ".text\n.globl lf\n.type lf,@function\nlf:\n mov c@GOTPCREL(%rip), %rax\n mov (%rax), %eax\n ret\n",
        &[],
    );
    let library = lib.link_ok(&["-shared"]).display().to_string();
    let mut t = TestDir::new();
    t.compile(
        "main.s",
        ".text\n.globl _start\n_start:\n call lf@PLT\n call af\n mov $60, %eax\n syscall\n",
        &[],
    );
    let member = t.obj(
        "a.s",
        ".text\n.globl af\n.type af,@function\naf:\n mov c(%rip), %eax\n ret\n.comm c,4,4\n",
        &[],
    );
    t.archive("liba.a", &[&member], "rcs");
    let (_, out) = t.link(&[
        "-dynamic-linker",
        interpreter,
        "--exclude-libs=ALL",
        &library,
    ]);
    assert!(
        !out.status.success(),
        "linked an excluded c a library needs"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("non-exported symbol 'c'"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shared = t.link_ok(&["-shared", "--exclude-libs=ALL", "-u", "af"]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &shared);
    assert!(!dynsyms.contains(" c\n"), "{dynsyms}");
}

/// An --as-needed library the link drops takes its references with it: one
/// to a definition --exclude-libs hides is no error then, as in GNU ld and
/// lld.
#[test]
fn a_dropped_as_needed_librarys_reference_to_an_excluded_definition_links() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let interpreter = "/lib64/ld-linux-x86-64.so.2";
    if !Path::new(interpreter).exists() {
        eprintln!("skipping: x86-64 ELF interpreter not available");
        return;
    }
    let mut lib = TestDir::new();
    lib.compile(
        "l.s",
        ".text\n.globl lf\n.type lf,@function\nlf:\n jmp cb@PLT\n",
        &[],
    );
    let library = lib.link_ok(&["-shared"]).display().to_string();
    let mut t = TestDir::new();
    let main = t.obj(
        "main.s",
        ".text\n.globl _start\n_start:\n call helper\n mov %eax, %edi\n mov $60, %eax\n syscall\n",
        &[],
    );
    let member = t.obj(
        "cb.s",
        ".text\n.globl cb\n.type cb,@function\ncb:\n mov $5, %eax\n ret\n\
         .globl helper\n.type helper,@function\nhelper:\n mov $1, %eax\n ret\n",
        &[],
    );
    let archive = t.path("libcb.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&member),
        "ar",
    );
    let (main, archive) = (main.display().to_string(), archive.display().to_string());
    let exe = t.link_ok(&[
        "-pie",
        "-dynamic-linker",
        interpreter,
        &main,
        &archive,
        "--exclude-libs=ALL",
        "--as-needed",
        &library,
        "--no-as-needed",
    ]);
    assert!(!readelf_stdout(&["-d", "-W"], &exe).contains("NEEDED"));
    assert_eq!(run(&exe).status.code(), Some(1));
}
