//! Script symbols in dynamic output: where they are, and who relocates them.

use super::*;
use bald_test_support_dynamic::driver::with_bald_in_dir;

const SCRIPT: &str = "SECTIONS { .mydata : { PROVIDE_HIDDEN(ph_start = .); vis_sym = .;\n\
     PROVIDE(pv_sym = .); KEEP(*(.mydata)) } }\nINSERT AFTER .data;\nfixed = 0x1234;\n";

fn run_here(t: &TestDir, program: &[&str]) -> String {
    let output = Command::new(t.path(program[0]))
        .args(&program[1..])
        .current_dir(t.dir.path())
        .env("LD_LIBRARY_PATH", t.dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A symbol a script assigns inside an output section moves with the image:
/// the library exports it in that section, not SHN_ABS, so `dlsym` finds
/// its loaded address, and the library's own GOT slot for it is the
/// loader's to fill. LLD keeps a fixed GOT value absolute; GNU -Bsymbolic
/// gives script-assigned absolute GOT values moving provenance.
#[test]
fn section_relative_script_symbols_are_relocated() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("s.lds"), SCRIPT).unwrap();
    std::fs::write(
        t.path("l.c"),
        "extern char vis_sym[], pv_sym[], ph_start[], fixed[];\n\
         __attribute__((section(\".mydata\"), used)) int md = 3;\n\
         char *get(void) { return vis_sym; }\n\
         char *get_pv(void) { return pv_sym; }\n\
         char *get_ph(void) { return ph_start; }\n\
         char *get_fixed(void) { return fixed; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("dl.c"),
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <stdio.h>\n\
         int main(int c, char **v) { void *h = dlopen(v[1], RTLD_NOW);\n\
         char *(*g)(void) = dlsym(h, \"get\"), *(*p)(void) = dlsym(h, \"get_pv\");\n\
         char *(*ph)(void) = dlsym(h, \"get_ph\"), *(*f)(void) = dlsym(h, \"get_fixed\");\n\
         void *md = dlsym(h, \"md\");\n\
         Dl_info info; dladdr(md, &info);\n\
         printf(\"%d %d %d %d %d %d\\n\", dlsym(h, \"vis_sym\") == md, g() == md, p() == md,\n\
                ph() == md, f() == (char *)0x1234, f() == (char *)info.dli_fbase + 0x1234); return 0; }\n",
    )
    .unwrap();
    for lld in [false, true] {
        for (lib, extra) in [("l.so", None), ("ls.so", Some("-Wl,-Bsymbolic"))] {
            let mut args = vec!["-O1", "-fPIC", "-shared", "l.c", "-Wl,-T,s.lds", "-o", lib];
            args.extend(extra);
            output_ok(
                personality_driver(&t, "gcc", lld)
                    .args(&args)
                    .current_dir(t.dir.path()),
                "link script symbols",
            );
            let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &t.path(lib));
            let field = |name: &str| {
                let line = (dynsym.lines())
                    .find(|l| l.split_whitespace().nth(7) == Some(name))
                    .unwrap_or_else(|| panic!("no {name}:\n{dynsym}"));
                line.split_whitespace().nth(6).unwrap().to_string()
            };
            assert_ne!(field("vis_sym"), "ABS", "{dynsym}");
            assert_eq!(field("vis_sym"), field("md"), "{dynsym}");
            assert_eq!(field("fixed"), "ABS", "{dynsym}");
            checked(
                Command::new("gcc")
                    .current_dir(t.dir.path())
                    .args(["dl.c", "-o", "dl", "-ldl"]),
            );
            assert_eq!(
                run_here(&t, &["dl", &format!("./{lib}")]),
                if !lld && extra.is_some() {
                    "1 1 1 1 0 1\n"
                } else {
                    "1 1 1 1 1 0\n"
                },
                "{lib} lld={lld}"
            );
        }
    }
    // An executable exporting one with -E gives the loader its run-time
    // address too.
    std::fs::write(
        t.path("pe.c"),
        "#include <stdio.h>\n#include <dlfcn.h>\nextern char vis_sym[];\n\
         __attribute__((section(\".mydata\"), used)) int md = 3;\n\
         int main(void) { printf(\"%d\\n\", dlsym(RTLD_DEFAULT, \"vis_sym\") == (void *)vis_sym); return 0; }\n",
    )
    .unwrap();
    with_bald_in_dir(
        &t,
        "gcc",
        &[
            "-O1",
            "-fPIE",
            "-pie",
            "pe.c",
            "-Wl,-E",
            "-Wl,-T,s.lds",
            "-o",
            "pe",
            "-ldl",
        ],
    );
    assert_eq!(run_here(&t, &["pe"]), "1\n");
}

/// `--defsym name=value` in a shared library is exported as SHN_ABS, with a
/// GLOB_DAT for the library's own GOT slot, so an executable linked against
/// the library resolves it. GNU ld and lld both export it.
#[test]
fn defsym_absolute_is_exported_from_shared_library() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(
        t.path("l.c"),
        "extern char absy[];\nchar *lib_abs(void) { return absy; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("m.c"),
        "#include <stdio.h>\nextern char absy[];\nchar *lib_abs(void);\n\
         int main(void) { printf(\"%d %d\\n\", absy == (char *)0x1234, lib_abs() == absy);\n\
         return 0; }\n",
    )
    .unwrap();
    with_bald_in_dir(
        &t,
        "gcc",
        &[
            "-O1",
            "-fPIC",
            "-shared",
            "l.c",
            "-Wl,--defsym=absy=0x1234",
            "-o",
            "libl.so",
        ],
    );
    let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &t.path("libl.so"));
    assert!(
        (dynsym.lines()).any(|l| l.split_whitespace().nth(7) == Some("absy")
            && l.split_whitespace().nth(6) == Some("ABS")),
        "{dynsym}"
    );
    with_bald_in_dir(&t, "gcc", &["-O1", "-fPIC", "m.c", "-L.", "-ll", "-o", "m"]);
    assert_eq!(run_here(&t, &["m"]), "1 1\n");
}
