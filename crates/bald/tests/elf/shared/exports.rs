use super::*;
use bald_test_support_lld::{Flavor, reference_lld_path};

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

/// GNU ld exports from an executable what the libraries it keeps define or
/// reference, so an --as-needed library the link drops asks for nothing,
/// while one a kept library names in DT_NEEDED counts; ld.lld exports what
/// any library on the line asks for. bald matches each by the name it runs
/// under, and either reference linker that is installed.
#[test]
fn a_dropped_as_needed_library_exports_nothing_under_gnu_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let mut library = |name: &str, source: &str, extra: &[&str]| {
        let object = t.obj(&format!("{name}.s"), source, &[]);
        let path = t.path(&format!("lib{name}.so"));
        let soname = format!("-soname=lib{name}.so");
        output_ok(
            Command::new(bald_executable())
                .args(["-shared", &soname, "-o"])
                .arg(&path)
                .arg(object)
                .args(extra),
            "bald -shared",
        );
        path.display().to_string()
    };
    // libl references cb; liba defines af and needs libl; libd defines
    // helper, which the executable defines too.
    let libl = library(
        "l",
        ".text\n.globl lf\n.type lf,@function\nlf:\n jmp cb@PLT\n",
        &[],
    );
    let liba = library(
        "a",
        ".text\n.globl af\n.type af,@function\naf:\n ret\n",
        &[&libl],
    );
    let libd = library(
        "d",
        ".text\n.globl helper\n.type helper,@function\nhelper:\n ret\n",
        &[],
    );
    let start = ".text\n.globl _start\n_start:\n call helper\n mov $60, %eax\n syscall\n";
    let main = t.obj("main.s", start, &[]).display().to_string();
    let main_af = t.obj("main_af.s", &format!("{start} call af@PLT\n"), &[]);
    let main_af = main_af.display().to_string();
    let member = t.obj(
        "cb.s",
        ".text\n.globl cb\n.type cb,@function\ncb:\n ret\n\
         .globl helper\n.type helper,@function\nhelper:\n ret\n",
        &[],
    );
    let archive = t.path("libcb.a");
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&member),
        "ar",
    );
    let archive = archive.display().to_string();
    let lld_driver = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld_driver).unwrap();
    let as_needed = |main: &str, libraries: &[&str]| {
        let mut args = vec![main.to_string(), archive.clone(), "--as-needed".into()];
        args.extend(libraries.iter().map(|library| library.to_string()));
        args.push("--no-as-needed".into());
        args
    };
    // (inputs, GNU ld's exports, ld.lld's exports)
    let cases: [(Vec<String>, &str, &str); 4] = [
        (as_needed(&main, &[&libl]), "", "cb"),
        (
            vec![main.clone(), archive.clone(), libl.clone()],
            "cb",
            "cb",
        ),
        (as_needed(&main_af, &[&liba, &libl]), "cb", "cb"),
        (as_needed(&main, &[&libd]), "", "helper"),
    ];
    let exported = |linker: &Path, inputs: &[String]| {
        let exe = t.path("out");
        output_ok(
            Command::new(linker)
                .args([
                    "-pie",
                    "-dynamic-linker",
                    "/lib64/ld-linux-x86-64.so.2",
                    "-o",
                ])
                .arg(&exe)
                .args(inputs),
            &linker.display().to_string(),
        );
        let mut names: Vec<String> = readelf_stdout(&["--dyn-syms", "-W"], &exe)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                (fields.len() >= 8 && fields[6] != "UND" && fields[6] != "Ndx")
                    .then(|| fields[7].to_string())
            })
            .collect();
        names.sort();
        names.join(" ")
    };
    let installed = |name: &str| Command::new(name).arg("--version").output().is_ok();
    for (inputs, gnu, lld) in &cases {
        assert_eq!(exported(&bald_executable(), inputs), *gnu, "{inputs:?}");
        assert_eq!(exported(&lld_driver, inputs), *lld, "ld.lld {inputs:?}");
        if installed("ld.bfd") {
            assert_eq!(
                exported(Path::new("ld.bfd"), inputs),
                *gnu,
                "ld.bfd {inputs:?}"
            );
        }
        assert_eq!(
            exported(&reference_lld_path(Flavor::LdLld), inputs),
            *lld,
            "real {inputs:?}"
        );
    }
}
