//! Correctness boundaries uncovered by GNU gold's debug and split-stack tests.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::process::Command;

#[test]
fn gdb_index_preserves_lookup_when_only_some_units_have_pubnames() {
    if !elf_x86_64_host() {
        return;
    }
    for reverse in [false, true] {
        let mut t = TestDir::new();
        let indexed = t.compile(
            "indexed.c",
            "struct Indexed { int x; }; struct Indexed indexed;",
            &["-g", "-gdwarf-4", "-ggnu-pubnames"],
        );
        t.compile("other.c", "struct Other { long x; }; struct Other other;", &["-g", "-gdwarf-4"]);
        if reverse {
            t.objects.reverse();
        }
        for flags in [
            vec!["-shared", "--gdb-index"],
            vec!["-shared", "--gdb-index", "--compress-debug-sections=zlib"],
            vec!["-shared", "--gdb-index", "--debug-names"],
        ] {
            let (image, output) = t.link(&flags);
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert!(String::from_utf8_lossy(&output.stderr).contains("omitting the incomplete index"));
            let headers = readelf_stdout(&["-SW"], &image);
            assert!(!headers.contains(" .gdb_index "), "{headers}");
            let info = readelf_stdout(&["--debug-dump=info"], &image);
            assert!(info.contains("Indexed") && info.contains("Other"), "{info}");
        }
        let (_, output) = t.link(&["-shared", "--gdb-index", "--fatal-warnings"]);
        assert!(!output.status.success());
        // Complete input still gets acceleration, even with an empty CU.
        t.objects.clear();
        t.objects.push(indexed);
        t.compile("empty.c", "", &["-g", "-gdwarf-4", "-ggnu-pubnames"]);
        let image = t.link_ok(&["-shared", "--gdb-index"]);
        assert!(readelf_stdout(&["-SW"], &image).contains(" .gdb_index "));
    }
}

/// GNU ld links `-fsplit-stack` objects without rewriting callers of
/// non-split code, and partial links keep the split-stack notes. The GNU
/// personality follows it (so gccgo and `-fsplit-stack` builds link); final
/// ld.lld-mode links refuse these objects, selected archive members included.
#[test]
fn split_stack_objects_link_in_gnu_mode_and_are_rejected_by_lld_final_links() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let split = t.obj(
        "split.s",
        ".text\n.globl split_function\nsplit_function: ret\n\
                     .section .note.GNU-split-stack,\"\",@progbits\n\
                     .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let archive = t.path("libsplit.a");
    output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(&split), "create split archive");
    let ordinary = t.compile(
        "ordinary.s",
        ".text\n.globl _start\n_start: ret\n\
                             .section .note.GNU-split-stack.suffix,\"\",@progbits\n\
                             .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for (linker, lld_mode) in [(bald_executable(), false), (lld, true)] {
        for flags in [vec![], vec!["-shared"], vec!["-r"]] {
            for input in [&split, &archive] {
                let image = t.path("split-out");
                let _ = std::fs::remove_file(&image);
                let output = Command::new(&linker)
                    .env("BALD_CACHE", "off")
                    .args(&flags)
                    .arg(&ordinary)
                    .args(["-u", "split_function"])
                    .arg(input)
                    .arg("-o")
                    .arg(&image)
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&output.stderr);
                if lld_mode && !flags.contains(&"-r") {
                    assert!(!output.status.success(), "ld.lld {flags:?} accepted split-stack input");
                    assert!(stderr.contains("error[unsupported-feature]"), "{stderr}");
                    assert!(stderr.contains("does not support split-stack objects; use --personality=gnu"), "{stderr}");
                    assert!(!image.exists(), "unsupported link published an output");
                } else {
                    assert!(output.status.success(), "lld={lld_mode} {flags:?}: {stderr}");
                    if flags.contains(&"-r") {
                        let sections = readelf_stdout(&["-SW"], &image);
                        assert!(sections.contains(" .note.GNU-split-stack "), "{sections}");
                    }
                }
            }
        }
    }
    // Unused members must not make an otherwise ordinary link fail.
    t.objects.push(archive);
    t.link_ok(&[]);
}

/// A gcc `-fsplit-stack` program (deep recursion that needs the stack to
/// grow in segments) links in the GNU personality and runs, as with GNU ld.
#[test]
fn gcc_split_stack_program_runs_when_linked_by_the_gnu_personality() {
    if !elf_x86_64_host() {
        return;
    }
    let probe = Command::new("gcc").args(["-fsplit-stack", "-x", "c", "-c", "-o", "/dev/null", "-"]).output();
    if !probe.is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: gcc -fsplit-stack unavailable");
        return;
    }
    let t = TestDir::new();
    let source = t.path("deep.c");
    std::fs::write(
        &source,
        "#include <stdio.h>\n\
         static int deep(int n) { volatile char pad[256]; pad[0] = (char)n; \
         return n == 0 ? pad[0] : deep(n - 1) + 1; }\n\
         int main(void) { printf(\"%d\\n\", deep(100000)); return 0; }\n",
    )
    .unwrap();
    let bin = t.path("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::os::unix::fs::symlink(bald_executable(), bin.join("ld")).unwrap();
    let exe = t.path("deep");
    output_ok(
        Command::new("gcc")
            .env("BALD_CACHE", "off")
            .arg(format!("-B{}/", bin.display()))
            .args(["-O0", "-fsplit-stack"])
            .arg(&source)
            .arg("-o")
            .arg(&exe),
        "link a gcc -fsplit-stack program with bald",
    );
    let run = output_ok(&mut Command::new(&exe), "run the split-stack program");
    assert_eq!(String::from_utf8_lossy(&run.stdout), "100000\n");
}
