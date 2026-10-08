//! Dynamic-linking rules glibc's test suite checks, matched to GNU ld.

use super::*;
use bald_test_support_dynamic::driver::with_bald_in_dir;

fn write(t: &TestDir, name: &str, source: &str) {
    std::fs::write(t.path(name), source).unwrap();
}

fn run_here(t: &TestDir, program: &str) -> String {
    let output = Command::new(t.path(program))
        .current_dir(t.dir.path())
        .env("LD_LIBRARY_PATH", t.dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn preinit_arrays_run_in_executables_and_are_refused_in_libraries() {
    if !elf_x86_64_host() {
        return;
    }
    // DT_PREINIT_ARRAY runs before the program's constructors; a shared
    // library may not have one (GNU ld's error).
    let t = TestDir::new();
    write(
        &t,
        "p.c",
        "#include <stdio.h>\nstatic int seen;\nstatic void pre(void) { seen = 7; }\n\
         void (*const pre_array[])(void) __attribute__((section(\".preinit_array\"), used)) = { pre };\n\
         int main(void) { printf(\"%d\\n\", seen); return 0; }\n",
    );
    with_bald_in_dir(&t, "gcc", &["-O1", "p.c", "-o", "p"]);
    assert_eq!(run_here(&t, "p"), "7\n");
    with_bald_in_dir(&t, "gcc", &["-O1", "-static", "p.c", "-o", "ps"]);
    assert_eq!(run_here(&t, "ps"), "7\n");
    let refused = with_bald("gcc", &t)
        .current_dir(t.dir.path())
        .args(["-O1", "-fPIC", "-shared", "p.c", "-o", "libp.so"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains(".preinit_array section is not allowed in DSO"),
        "{refused:?}"
    );
}

#[test]
fn a_shared_librarys_undefined_reference_extracts_archive_members() {
    if !elf_x86_64_host() {
        return;
    }
    // GNU ld pulls in the archive member that defines what a shared library
    // on the command line needs, and exports it for the library to bind.
    let t = TestDir::new();
    write(
        &t,
        "dl.c",
        "int helper(void);\nint lib_fn(void) { return helper(); }\n",
    );
    write(&t, "hp.c", "int helper(void) { return 42; }\n");
    write(
        &t,
        "mn.c",
        "#include <stdio.h>\nint lib_fn(void);\nint main(void) { printf(\"%d\\n\", lib_fn()); return 0; }\n",
    );
    with_bald_in_dir(&t, "gcc", &["-fPIC", "-c", "dl.c", "hp.c", "mn.c"]);
    with_bald_in_dir(&t, "gcc", &["-shared", "dl.o", "-o", "libdl1.so"]);
    output_ok(
        Command::new("ar")
            .current_dir(t.dir.path())
            .args(["rcs", "libhp.a", "hp.o"]),
        "ar",
    );
    with_bald_in_dir(&t, "gcc", &["mn.o", "./libdl1.so", "libhp.a", "-o", "mn"]);
    assert_eq!(run_here(&t, "mn"), "42\n");
    assert!(dynsym_defines(
        &readelf_stdout(&["--dyn-syms", "-W"], &t.path("mn")),
        "helper"
    ));
}

#[test]
fn function_pointers_in_data_stay_symbolic_so_protected_functions_compare_equal() {
    if !elf_x86_64_host() {
        return;
    }
    // A PIE's pointer in writable data to a library's protected function is
    // a symbolic dynamic relocation, as in GNU ld, not a canonical PLT entry
    // (the library binds its protected functions locally, so a canonical
    // entry would break pointer equality). A call-only import gets a plain
    // PLT entry: no address in the executable's symbol table.
    let t = TestDir::new();
    write(
        &t,
        "lib.c",
        "__attribute__((visibility(\"protected\"))) int prot(void) { return 5; }\n\
         int called(void) { return 6; }\n\
         void *prot_address(void) { return prot; }\n",
    );
    write(
        &t,
        "main.c",
        "#include <stdio.h>\nint prot(void); int called(void); void *prot_address(void);\n\
         int (*ptr)(void) = prot;\n\
         int main(void) { printf(\"%d %d %d\\n\", (void *)ptr == prot_address(), ptr(), called()); return 0; }\n",
    );
    with_bald_in_dir(
        &t,
        "gcc",
        &["-O1", "-fPIC", "-shared", "lib.c", "-o", "libprot.so"],
    );
    with_bald_in_dir(
        &t,
        "gcc",
        &["-O1", "-pie", "-fPIE", "main.c", "-L.", "-lprot", "-o", "m"],
    );
    assert_eq!(run_here(&t, "m"), "1 5 6\n");
    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &t.path("m"));
    for name in [" prot", " called"] {
        let line = symbols.lines().find(|l| l.ends_with(name)).unwrap();
        assert!(
            line.contains("0000000000000000"),
            "{name} has a canonical address: {line}"
        );
    }
}
