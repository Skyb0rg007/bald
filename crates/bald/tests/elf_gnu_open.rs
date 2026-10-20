#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Remaining GNU testsuite/script-fuzzer findings, checked against GNU ld.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};
use std::process::Command;

fn assemble(t: &TestDir, name: &str, source: &str) -> PathBuf {
    let path = t.path(&format!("{name}.s"));
    std::fs::write(&path, source).unwrap();
    let object = path.with_extension("o");
    let out = Command::new("as")
        .arg(path)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    object
}

fn link(t: &TestDir, linker: &Path, flags: &[&str], objects: &[&Path]) -> PathBuf {
    let image = t.path("out");
    let out = Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{linker:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    image
}

fn linkers() -> [PathBuf; 2] {
    [PathBuf::from("ld"), bald_executable()]
}

fn section(image: &Path, name: &str) -> Option<(String, u64, usize, usize, String)> {
    let text = readelf_stdout(&["-SW"], image);
    text.lines()
        .filter_map(|line| line.split_once(']'))
        .find_map(|(_, rest)| {
            let fields: Vec<_> = rest.split_whitespace().collect();
            if fields.first().copied() != Some(name) {
                return None;
            }
            let hex = |i: usize| u64::from_str_radix(fields[i], 16).unwrap();
            Some((
                fields[1].to_owned(),
                hex(2),
                hex(3) as usize,
                hex(4) as usize,
                fields[6].to_owned(),
            ))
        })
}

#[test]
fn defined_reads_definitions_preceding_script_overrides() {
    let t = TestDir::new();
    let object = assemble(
        &t,
        "defined",
        ".text\n.globl _start,defined\n_start:nop\ndefined:nop\n.weak weak\nweak:nop\n.comm common,8,8\n.data\n.quad undef,undefweak\n.weak undefweak\n",
    );
    let script = t.path("defined.t");
    let names = ["defined", "weak", "common", "undef", "undefweak"];
    let mut source = String::from(
        "SECTIONS { .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) *(COMMON) } }\n",
    );
    for name in names {
        source.push_str(&format!(
            "{name}_pre = DEFINED({name}); {name} = 1; {name}_post = DEFINED({name});\n"
        ));
    }
    std::fs::write(&script, source).unwrap();
    for linker in linkers() {
        let image = link(&t, &linker, &["-T", script.to_str().unwrap()], &[&object]);
        for name in names {
            assert_eq!(
                sym_addr(&image, &format!("{name}_pre")),
                u64::from(!name.starts_with("undef")),
                "{linker:?}: {name}"
            );
            assert_eq!(
                sym_addr(&image, &format!("{name}_post")),
                1,
                "{linker:?}: {name}"
            );
        }
    }
}

#[test]
fn conditional_self_assignment_reads_the_original_defsym() {
    let t = TestDir::new();
    let object = assemble(&t, "defsym", ".text\n.globl _start\n_start:nop\n");
    let script = t.path("defsym.t");
    std::fs::write(
        &script,
        "SECTIONS { .text : { *(.text) } } _START = DEFINED(_START) ? _START : 0x900;",
    )
    .unwrap();
    for linker in linkers() {
        for (flags, expected) in [(vec!["--defsym", "_START=0x800"], 0x800), (vec![], 0x900)] {
            let mut flags = flags;
            flags.extend(["-T", script.to_str().unwrap()]);
            let image = link(&t, &linker, &flags, &[&object]);
            assert_eq!(sym_addr(&image, "_START"), expected, "{linker:?}");
        }
    }
}

#[test]
fn data_commands_read_the_final_address_of_empty_descriptions() {
    let t = TestDir::new();
    let object = assemble(&t, "data", ".text\n.globl _start\n_start:\n");
    let script = t.path("data.t");
    std::fs::write(&script, "SECTIONS { . = 0x1000 + SIZEOF_HEADERS; .text ALIGN(0x20) : { LONG(label - .) label = .; LONG(ADDR(.other)) } .other 0x2000 : {} }").unwrap();
    for linker in linkers() {
        let image = link(&t, &linker, &["-T", script.to_str().unwrap()], &[&object]);
        let (_, _, at, size, _) = section(&image, ".text").unwrap();
        let bytes = std::fs::read(image).unwrap();
        assert_eq!(
            &bytes[at..at + size],
            &[4, 0, 0, 0, 0, 0x20, 0, 0],
            "{linker:?}"
        );
    }
}

#[test]
fn unused_provides_do_not_move_the_empty_data_cursor() {
    let t = TestDir::new();
    let object = assemble(&t, "empty", ".text\n.globl _start\n_start:.space 16\n");
    let script = t.path("empty.t");
    for address in ["", "ALIGN(0x1000) + (. & (0x1000 - 1))"] {
        std::fs::write(&script, format!("SECTIONS {{ .text 0 : {{ *(.text) }} .data {address} : {{ PROVIDE(__data_start = .); *(.data) }} __data_end = .; .bss : {{ *(.bss) }} /DISCARD/ : {{ *(*) }} }}")).unwrap();
        for linker in linkers() {
            let image = link(
                &t,
                &linker,
                &["-Tdata=0x200", "-T", script.to_str().unwrap()],
                &[&object],
            );
            assert_eq!(
                sym_addr(&image, "__data_end"),
                0x10,
                "{linker:?}: {address}"
            );
        }
    }
}

#[test]
fn absent_backend_tables_keep_explicit_dot_markers() {
    let t = TestDir::new();
    let object = assemble(&t, "tables", ".text\n.globl _start\n_start:nop\n");
    let script = t.path("tables.t");
    let bald_lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald_lld).unwrap();
    for name in [".hash", ".data.rel.ro", ".tbss", ".dynbss"] {
        for marker in [". = .;", "marker = .;"] {
            std::fs::write(&script, format!(
                "SECTIONS {{ . = 0x1000; .text : {{ *(.text) }} {name} : {{ {marker} *({name}) }} }}"
            )).unwrap();
            for (lld, linkers) in [
                (false, linkers()),
                (true, [reference_lld_path(Flavor::LdLld), bald_lld.clone()]),
            ] {
                let mut tables = Vec::new();
                for linker in linkers {
                    let image = link(
                        &t,
                        &linker,
                        &["-pie", "--hash-style=gnu", "-T", script.to_str().unwrap()],
                        &[&object],
                    );
                    let table = section(&image, name);
                    if !lld && marker == "marker = .;" {
                        assert!(table.is_none(), "{linker:?}: {name}");
                        continue;
                    }
                    let table = table.unwrap_or_else(|| panic!("{linker:?}: no {name}"));
                    assert_eq!(table.3, 0, "{linker:?}: {name}");
                    tables.push((table.0, table.4));
                }
                assert!(
                    tables.is_empty() || tables[0] == tables[1],
                    "{name}: {tables:?}"
                );
            }
        }
    }
}

#[test]
fn lld_script_orphans_follow_rank_and_synthetic_input_order() {
    let t = TestDir::new();
    let library = assemble(
        &t,
        "versioned",
        ".text\n.globl f\n.type f,@function\nf:ret\n",
    );
    let version = t.path("version.t");
    std::fs::write(&version, "V { global: f; };\n").unwrap();
    let dso = t.path("libf.so");
    let out = Command::new("ld")
        .args(["-shared", "-soname", "libf.so", "--version-script"])
        .arg(version)
        .arg(&library)
        .arg("-o")
        .arg(&dso)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let object = assemble(
        &t,
        "orphan",
        ".text\n.globl _start\n.type _start,@function\n_start:\n.cfi_startproc\ncall f\nret\n.cfi_endproc\n.data\n.quad f\n.section .note.ABI-tag,\"a\",@note\n.balign 4\n.long 4,16,1\n.asciz \"GNU\"\n.long 0,3,2,0\n.section .note.gnu.property,\"a\",@note\n.balign 8\n.long 4,16,5\n.asciz \"GNU\"\n.long 0xc0008002,4,1,0\n",
    );
    let script = t.path("orphan.t");
    let bald = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &bald).unwrap();
    for source in [
        "SECTIONS { . = 0x1000; .text : { *(.text) } .data : { *(.data) } }",
        "SECTIONS { . = 0x1000; .dynstr : {} .text : { *(.text) } .data : { *(.data) } }",
        "SECTIONS { . = 0x1000; .rela.plt : {} .data : { *(.data) } .text : { *(.text) } .eh_frame : {} }",
    ] {
        std::fs::write(&script, source).unwrap();
        let images = [reference_lld_path(Flavor::LdLld), bald.clone()].map(|linker| {
            let image = link(
                &t,
                &linker,
                &[
                    "-shared",
                    "--hash-style=both",
                    "--eh-frame-hdr",
                    "-T",
                    script.to_str().unwrap(),
                ],
                &[&object, &dso],
            );
            assert!(
                section(&image, ".note.gnu.property").is_none(),
                "{linker:?}"
            );
            let mut order: Vec<_> = [
                ".text",
                ".data",
                ".note.ABI-tag",
                ".dynsym",
                ".gnu.version",
                ".gnu.version_r",
                ".gnu.hash",
                ".hash",
                ".dynstr",
                ".rela.dyn",
                ".rela.plt",
                ".dynamic",
                ".plt",
                ".got.plt",
                ".eh_frame_hdr",
                ".eh_frame",
            ]
            .into_iter()
            .filter_map(|name| section(&image, name).map(|s| (s.1, name)))
            .collect();
            order.sort_unstable();
            (
                order.into_iter().map(|(_, name)| name).collect::<Vec<_>>(),
                section(&image, ".dynstr").unwrap().3,
            )
        });
        assert_eq!(images[0], images[1], "{source}");
    }
}

#[test]
fn header_size_cycles_converge_without_losing_runtime_metadata() {
    let t = TestDir::new();
    let source = t.path("main.cc");
    std::fs::write(&source, include_str!("fixtures/gnu_script_cycle.cc")).unwrap();
    let object = t.path("main.o");
    let out = Command::new("g++")
        .args(["-fPIE", "-O1", "-c"])
        .arg(source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let source = t.path("lib.c");
    std::fs::write(
        &source,
        "int shared_value = 11; int shared_get(void) { return shared_value + 1; }\n",
    )
    .unwrap();
    let out = Command::new("gcc")
        .args(["-shared", "-fPIC"])
        .arg(source)
        .arg("-o")
        .arg(t.path("libcycle.so"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let script = t.path("cycle.t");
    std::fs::write(
        &script,
        "SECTIONS {\n\
      . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;\n\
      .rela.plt : { *(.rela.plt) }\n\
      .dynstr ALIGN(128) : { KEEP(*(.dynstr)) }\n\
      . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n\
      .text : { *(.text .text.*) }\n\
      . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n\
      .gcc_except_table : { *(.gcc_except_table .gcc_except_table.*) }\n\
      . = ALIGN(CONSTANT(MAXPAGESIZE)) + (. & (CONSTANT(MAXPAGESIZE) - 1));\n\
      .got : {} .bss : { *(.bss .bss.*) *(COMMON) }\n\
      .data ALIGN(128) : { *(.data .data.*) } }\n",
    )
    .unwrap();
    for (label, linker) in [
        ("gnu", PathBuf::from("/usr/bin/ld")),
        ("bald", bald_executable()),
    ] {
        let driver = t.path(label);
        std::fs::create_dir(&driver).unwrap();
        std::os::unix::fs::symlink(linker, driver.join("ld")).unwrap();
        for padding in [0, 32, 64, 96, 128, 160, 192] {
            let image = t.path("cycle");
            let rpath = format!("{}:{}", t.dir.path().display(), "x".repeat(padding));
            let out = Command::new("g++")
                .arg(format!("-B{}/", driver.display()))
                .args(["-pie", "-Wl,--eh-frame-hdr", "-T"])
                .arg(&script)
                .arg(&object)
                .arg("-L")
                .arg(t.dir.path())
                .arg("-lcycle")
                .arg(format!("-Wl,-rpath,{rpath}"))
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{label}, padding={padding}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let out = Command::new(&image).output().unwrap();
            assert!(out.status.success(), "{label}, padding={padding}: {out:?}");
            assert_eq!(out.stdout, b"1 7 11 17\n");
        }
    }
}

#[test]
fn plt_payload_aligns_inside_a_less_aligned_script_section() {
    let t = TestDir::new();
    let library = assemble(
        &t,
        "lib",
        ".text\n.globl f\n.type f,@function\nf:mov $42,%eax\nret\n",
    );
    let dso = t.path("lib.so");
    let out = Command::new("ld")
        .args(["-shared", "-soname", "lib.so"])
        .arg(&library)
        .arg("-o")
        .arg(&dso)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let object = assemble(
        &t,
        "plt",
        ".text\n.globl _start\n_start:call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
    );
    let script = t.path("plt.t");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x1008; .plt ALIGN(8) : { *(.plt) } .text : { *(.text) } }",
    )
    .unwrap();
    for linker in linkers() {
        let image = link(
            &t,
            &linker,
            &[
                "-pie",
                "-T",
                script.to_str().unwrap(),
                "--dynamic-linker",
                "/lib64/ld-linux-x86-64.so.2",
                "-rpath",
                t.dir.path().to_str().unwrap(),
            ],
            &[&object, &dso],
        );
        let (_, address, _, size, _) = section(&image, ".plt").unwrap();
        assert_eq!((address, size), (0x1008, 40), "{linker:?}");
        let out = Command::new(image).output().unwrap();
        assert_eq!(out.status.code(), Some(42), "{linker:?}: {out:?}");
    }
}

#[test]
fn dependency_audits_merge_from_direct_libraries() {
    let t = TestDir::new();
    let object = assemble(&t, "audit", ".text\n.globl _start,f\n_start:ret\nf:ret\n");
    let mut dsos = Vec::new();
    for (index, audit) in ["a.so:b.so", "b.so:c.so", "d.so"].iter().enumerate() {
        let dso = t.path(&format!("lib{index}.so"));
        let out = Command::new("ld")
            .args([
                "-shared",
                "--audit",
                audit,
                "-soname",
                &format!("lib{index}.so"),
            ])
            .arg(&object)
            .arg("-o")
            .arg(&dso)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        dsos.push(dso);
    }
    for linker in linkers() {
        for shared in [false, true] {
            let mut flags = vec!["--depaudit=x.so"];
            if shared {
                flags.push("-shared");
            }
            flags.extend([
                dsos[0].to_str().unwrap(),
                dsos[1].to_str().unwrap(),
                "--as-needed",
                dsos[2].to_str().unwrap(),
            ]);
            let image = link(&t, &linker, &flags, &[&object]);
            let dynamic = readelf_stdout(&["-dW"], &image);
            assert!(
                dynamic.contains("Dependency audit library: [x.so:a.so:b.so:c.so:d.so]"),
                "{linker:?}: {dynamic}"
            );
        }
    }
}

#[test]
fn overridden_definitions_keep_forward_reads_and_original_self_values() {
    let t = TestDir::new();
    for (label, definition, expected) in [
        ("section", ".globl x\nx:nop", 0x1001),
        ("common", ".comm x,8,8", 0x1008),
    ] {
        let object = assemble(
            &t,
            label,
            &format!(".text\n.globl _start\n_start:nop\n{definition}\n"),
        );
        let script = t.path("overrides.t");
        for (expression, value, forward) in [
            ("pre = x; x = 0x1234;", 0x1234, true),
            ("x = DEFINED(x) ? x : 0x900;", expected, false),
            ("x = x + 4;", expected + 4, false),
        ] {
            std::fs::write(&script, format!("SECTIONS {{ . = 0x1000; .text : {{ *(.text) }} .bss : {{ *(COMMON) }} }} {expression}")).unwrap();
            for linker in linkers() {
                let image = link(&t, &linker, &["-T", script.to_str().unwrap()], &[&object]);
                assert_eq!(sym_addr(&image, "x"), value, "{label}: {linker:?}");
                if forward {
                    assert_eq!(sym_addr(&image, "pre"), 0x1234, "{label}: {linker:?}");
                }
            }
        }
    }
}
