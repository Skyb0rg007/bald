//! Imports under `--gc-sections`.

use super::*;
use bald_test_support_dynamic::driver::with_bald_in_dir;

/// Under --gc-sections a name only collected code used is no import: it
/// leaves .dynsym, and an --as-needed library nothing live uses is not
/// needed, as in lld. Without collection the symbol-table reference keeps
/// both, as in ld.
#[test]
fn imports_only_collected_code_used_leave_the_dynamic_symbol_table() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("lib.c"), "int libfn(int x) { return x + 1; }\n").unwrap();
    std::fs::write(
        t.path("m.c"),
        "#include <stdio.h>\nint libfn(int);\n\
         int unused(void) { return libfn(1); }\n\
         int main(void) { puts(\"ok\"); return 0; }\n",
    )
    .unwrap();
    with_bald_in_dir(&t, "gcc", &["-fPIC", "-shared", "lib.c", "-o", "liblf.so"]);
    for lld in [false, true] {
        for (gc, kept) in [(true, false), (false, true)] {
            let mut args = vec!["-O1", "-ffunction-sections", "m.c", "-o", "m"];
            if gc {
                args.push("-Wl,--gc-sections");
            }
            args.extend(["-Wl,--as-needed", "-L.", "-llf"]);
            output_ok(
                personality_driver(&t, "gcc", lld)
                    .args(&args)
                    .current_dir(t.dir.path()),
                "link GC imports",
            );
            let out = run_with_library_path(&t.path("m"), t.dir.path().to_str().unwrap());
            assert_eq!(String::from_utf8_lossy(&out.stdout), "ok\n");
            let dynsym = readelf_stdout(&["--dyn-syms", "-W"], &t.path("m"));
            let dynamic = readelf_stdout(&["-dW"], &t.path("m"));
            assert_eq!(dynsym.contains(" libfn"), kept, "gc={gc}: {dynsym}");
            assert_eq!(
                dynamic.contains("[liblf.so]"),
                !lld || kept,
                "gc={gc}: {dynamic}"
            );
        }
    }
}
