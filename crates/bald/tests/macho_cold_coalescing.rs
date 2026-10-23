//! Cold links must preserve atom reachability and literal section contracts.
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le32, le64, read_at_vmaddr, section, segments};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, ld64, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGETS: [(&str, &str); 2] = [
    ("arm64", "arm64-apple-macos11"),
    ("x86_64", "x86_64-apple-macos11"),
];

#[test]
fn pruned_frames_keep_their_cies_and_function_pointers() {
    if !have_tools() {
        eprintln!("skipping: Mach-O cross tools unavailable");
        return;
    }
    for (arch, target) in TARGETS {
        let t = Md::new();
        let mut source = String::from(".text\n.globl _main\n_main:\n");
        for name in ["_f3", "_f7"] {
            source += &format!("{} {name}\n", if arch == "arm64" { "bl" } else { "callq" });
        }
        source += "ret\n.globl _personality\n_personality: ret\n";
        // A CFA expression forces DWARF frames instead of compact unwind.
        let cfa = if arch == "arm64" {
            "0x8f,0x00"
        } else {
            "0x77,0x08"
        };
        for i in 0..8 {
            source += &format!(
                ".p2align 2\n.globl _f{i}\n_f{i}:\n.cfi_startproc\n\
                 .cfi_personality 155, _personality\n.cfi_lsda 16, L{i}\n\
                 .cfi_escape 0x0f,0x02,{cfa}\nret\n.cfi_endproc\n"
            );
        }
        source += ".section __TEXT,__gcc_except_tab\n";
        for i in 0..8 {
            source += &format!("L{i}: .long {i}\n");
        }
        source += ".subsections_via_symbols\n";
        let object = t.cc_for(target, "frames.s", &source);
        for threads in [1, 4] {
            let image = link(
                &t,
                arch,
                &[&object],
                &["-dead_strip", "-no_deduplicate"],
                threads,
            );
            let data = std::fs::read(&image).unwrap();
            let eh = section(&data, "__eh_frame").expect("live functions have frames");
            let bytes = &data[eh.file_offset as usize..][..eh.size as usize];
            let mut cies = Vec::new();
            let mut functions = Vec::new();
            let mut at = 0;
            while at + 8 <= bytes.len() {
                let length = le32(bytes, at) as usize;
                if length == 0 {
                    break;
                }
                let pointer = le32(bytes, at + 4);
                if pointer == 0 {
                    cies.push(at);
                } else {
                    let cie = (at + 4).checked_sub(pointer as usize).unwrap();
                    assert!(cies.contains(&cie), "{arch}/{threads}: invalid CIE");
                    functions.push((eh.address + at as u64 + 8).wrapping_add(le64(bytes, at + 8)));
                }
                at += length + 4;
            }
            functions.sort_unstable();
            let mut expected = [sym_addr(&image, "_f3"), sym_addr(&image, "_f7")];
            expected.sort_unstable();
            assert_eq!(functions, expected, "{arch}/{threads}: moved FDE targets");
        }
    }
}

fn link(t: &Md, arch: &str, objects: &[&Path], options: &[&str], threads: usize) -> PathBuf {
    let image = t.path("app");
    let out = Command::new(bald_executable())
        .args([
            "--no-fork",
            "-arch",
            arch,
            "-static",
            "-platform_version",
            "macos",
            "11",
            "11",
            "-e",
            "_main",
            "-o",
        ])
        .arg(&image)
        .args(options)
        .args(objects)
        .arg(format!("--threads={threads}"))
        .env("BALD_CACHE", "0")
        .output()
        .unwrap();
    assert_success(&out, "cold coalescing link");
    image
}

#[test]
fn coalescing_follows_transitive_local_references_without_retaining_dead_cycles() {
    if !have_tools() {
        eprintln!("skipping: Mach-O cross tools unavailable");
        return;
    }
    for (arch, target) in TARGETS {
        let t = Md::new();
        let chosen = t.cc_for(
            target,
            "chosen.s",
            ".data\n.globl _a,_b,_c,_d,_e\n_a: .quad 1\n_b: .quad 2\n_c: .quad 3\n\
             _d: .quad 4\n_e: .quad 5\n.subsections_via_symbols\n",
        );
        for reverse in [false, true] {
            let mut source = String::from(
                ".text\n.globl _main\n_main: ret\n.data\n.globl _root\n_root: .quad l_a\n",
            );
            let mut edges = vec![("a", "b"), ("b", "c"), ("c", "a"), ("d", "e"), ("e", "d")];
            if reverse {
                edges.reverse();
            }
            for (name, next) in edges {
                source += &format!(
                    ".section __DATA,__weak_{name},regular\n.globl _{name}\n\
                     .weak_definition _{name}\n_{name}:\nl_{name}: .quad l_{next}\n"
                );
            }
            source += ".subsections_via_symbols\n";
            let copies = t.cc_for(target, "copies.s", &source);
            for threads in [1, 4] {
                let image = link(&t, arch, &[&chosen, &copies], &["-no_deduplicate"], threads);
                let data = std::fs::read(&image).unwrap();
                let a = section(&data, "__weak_a").expect("root must keep its local weak copy");
                let b = section(&data, "__weak_b").expect("weak copy's dependency was dropped");
                let c = section(&data, "__weak_c").expect("transitive weak dependency was dropped");
                for (address, expected) in [
                    (sym_addr(&image, "_root"), a.address),
                    (a.address, b.address),
                    (b.address, c.address),
                    (c.address, a.address),
                ] {
                    assert_eq!(
                        le64(&read_at_vmaddr(&data, address, 8).unwrap(), 0),
                        expected
                    );
                }
                for name in ["__weak_d", "__weak_e"] {
                    assert!(section(&data, name).is_none(), "unreached cycle survived");
                }
            }
        }
    }
}

#[test]
fn literal_folding_keeps_segment_and_section_identity() {
    if !have_tools() {
        eprintln!("skipping: Mach-O cross tools unavailable");
        return;
    }
    for (arch, target) in TARGETS {
        let t = Md::new();
        let object = t.cc_for(
            target,
            "names.s",
            ".text\n.globl _main\n_main: ret\n\
             .section __TEXT,__cstring,cstring_literals\n\
             .globl _one,_clone\n_one: .asciz \"same\"\n_clone: .asciz \"same\"\n\
             .section __TEXT,__objc_methname,cstring_literals\n\
             .globl _two\n_two: .asciz \"same\"\n\
             .section __DATA,__cstring,cstring_literals\n\
             .globl _three\n_three: .asciz \"same\"\n.subsections_via_symbols\n",
        );
        for threads in [1, 4] {
            for options in [vec!["--deduplicate-strings"], vec!["--icf=all"]] {
                let image = link(&t, arch, &[&object], &options, threads);
                let data = std::fs::read(&image).unwrap();
                let one = sym_addr(&image, "_one");
                assert_eq!(one, sym_addr(&image, "_clone"));
                for (segment, name, symbol) in [
                    ("__TEXT", "__cstring", "_one"),
                    ("__TEXT", "__objc_methname", "_two"),
                    ("__DATA", "__cstring", "_three"),
                ] {
                    let output = segments(&data)
                        .into_iter()
                        .flat_map(|s| s.sections)
                        .find(|s| s.segment == segment && s.name == name)
                        .expect("literal folding removed an output section");
                    assert_eq!(output.size, 5);
                    assert_eq!(sym_addr(&image, symbol), output.address);
                    assert_eq!(read_at_vmaddr(&data, output.address, 5).unwrap(), b"same\0");
                }
            }
        }
        // LLD also keeps the Objective-C name section distinct. Its policy
        // canonicalizes __cstring's segment, so only compare section names.
        let reference = t.path("reference");
        let out = Command::new(ld64())
            .args([
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "11",
                "11",
                "-e",
                "_main",
                "-o",
            ])
            .arg(&reference)
            .arg(&object)
            .output()
            .unwrap();
        assert_success(&out, "reference literal namespaces");
        assert_ne!(sym_addr(&reference, "_one"), sym_addr(&reference, "_two"));
    }
}

#[test]
fn interior_symbols_do_not_split_c_string_fragments() {
    if !have_tools() {
        eprintln!("skipping: Mach-O cross tools unavailable");
        return;
    }
    for (arch, target) in TARGETS {
        let t = Md::new();
        let object = t.cc_for(
            target,
            "interior.s",
            ".text\n.globl _main\n_main: ret\n.cstring\n.asciz \"lo\"\n\
             .globl _full,_mid\n_full: .ascii \"hel\"\n_mid: .asciz \"lo\"\n\
             .data\n.globl _pointers\n_pointers: .quad _full,_mid\n.subsections_via_symbols\n",
        );
        for threads in [1, 4] {
            for options in [
                vec!["--deduplicate-strings"],
                vec!["--icf=all"],
                vec!["-dead_strip", "-u", "_pointers"],
            ] {
                let image = link(&t, arch, &[&object], &options, threads);
                let data = std::fs::read(&image).unwrap();
                let full = sym_addr(&image, "_full");
                let mid = sym_addr(&image, "_mid");
                assert_eq!(mid, full + 3, "interior symbol moved outside its string");
                assert_eq!(read_at_vmaddr(&data, full, 6).unwrap(), b"hello\0");
                assert_eq!(read_at_vmaddr(&data, mid, 3).unwrap(), b"lo\0");
            }
        }
    }
}
