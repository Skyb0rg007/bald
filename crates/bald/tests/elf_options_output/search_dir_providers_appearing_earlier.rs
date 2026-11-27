#![cfg(target_os = "linux")]
//! A file appearing in an earlier script `SEARCH_DIR` takes over an `INPUT`
//! or `GROUP` file or `-l` library found in a later one: a retained link
//! whose script and former inputs did not change must notice it, as GNU ld
//! 2.44 and LLD select it.

use bald_test_support_host_tools::asm_links::AsmLinks;

const NOTE: &str = ".section .note.GNU-stack,\"\",@progbits\n";

#[test]
fn earlier_search_dirs_invalidate_retained_later_providers_when_a_file_appears() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let main = t.obj(
        "main",
        &format!(".text\n.globl _start\n_start: call selected; mov %eax,%edi; mov $60,%eax; syscall\n{NOTE}"),
    );
    for dir in ["early", "late"] {
        std::fs::create_dir(t.path(dir)).unwrap();
    }
    t.write("first.ld", &format!("SEARCH_DIR(\"{}\")\n", t.path("early").display()));
    let selected =
        |value: u32| t.obj("selected", &format!(".text\n.globl selected\nselected: mov ${value},%eax; ret\n{NOTE}"));
    let inputs = [main.as_str(), "first.ld", "second.ld"];
    for [reference, bald] in t.pairs() {
        for command in ["INPUT", "GROUP"] {
            for library in [false, true] {
                let why = format!("{} {command} library={library}", bald.display());
                let (file, entry) = if library { ("libchosen.a", "-lchosen") } else { ("chosen.o", "chosen.o") };
                let place = |dir: &str, object: &str| {
                    let path = format!("{dir}/{file}");
                    if library {
                        t.tool("llvm-ar", &["crs", &path, object]);
                    } else {
                        std::fs::copy(t.path(object), t.path(&path)).unwrap();
                    }
                };
                let _ = std::fs::remove_file(t.path(&format!("early/{file}")));
                place("late", &selected(7));
                t.write("second.ld", &format!("SEARCH_DIR(\"{}\") {command}({entry})\n", t.path("late").display()));
                for _ in 0..2 {
                    t.incremental_pair(&bald, &inputs, true);
                    assert_eq!(t.exit_code("out"), Some(7), "{why}");
                }
                place("early", &selected(13));
                // Neither script nor any former input changed: the newly
                // appearing earlier candidate alone invalidates reuse.
                let log = t.incremental_pair(&bald, &inputs, true);
                assert!(!log.contains("null-link"), "{why}: {log}");
                assert_eq!(t.exit_code("out"), Some(13), "{why}");
                t.link_to_ok(&reference, "reference", &inputs, false);
                assert_eq!(t.exit_code("reference"), Some(13), "{why}");
            }
        }
    }
}
