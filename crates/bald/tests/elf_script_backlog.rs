#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::Path;
use std::process::{Command, Output};

fn link(t: &TestDir, object: &Path, script: &str, flags: &[&str]) -> Output {
    std::fs::write(t.path("script.ld"), script).unwrap();
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-T"])
        .arg(t.path("script.ld"))
        .args(flags)
        .arg(object)
        .arg("-o")
        .arg(t.path("image"))
        .output()
        .unwrap()
}

#[test]
fn lld_short_circuits_literal_and_deferred_arithmetic() {
    use bald_test_support_base::elf_tools::sym_addr;
    use bald_test_support_lld::{Flavor, reference_lld};
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("short.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for (expr, expected) in [
        ("0 && (1/0)", 0),
        ("1 || (1/0)", 1),
        ("1 ? 7 : (1/0)", 7),
        ("0 ? (1%0) : 9", 9),
        ("gate && (1/zero)", 0),
        ("(!gate) || (1/zero)", 1),
        ("gate ? (1/zero) : 11", 11),
    ] {
        let script = t.path("short.ld");
        std::fs::write(
            &script,
            format!(
                "SECTIONS {{ .text 0x400000 : {{ *(.text) }} gate = 0; zero = 0; value = {expr}; }}"
            ),
        )
        .unwrap();
        for reference in [false, true] {
            let image = t.path(if reference { "reference" } else { "candidate" });
            let mut command = if reference {
                reference_lld(Flavor::LdLld)
            } else {
                let mut cmd = Command::new(bald_executable());
                cmd.args(["-flavor", "gnu"]);
                cmd
            };
            let result = command
                .env("BALD_CACHE", "off")
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{expr}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(sym_addr(&image, "value"), expected, "{expr}");
        }
    }
}

fn section_bytes(image: &Path, name: &str) -> Vec<u8> {
    let sections = readelf_stdout(&["-SW"], image);
    let fields: Vec<_> = sections
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap()
        .split_whitespace()
        .collect();
    let at = fields.iter().position(|field| *field == name).unwrap();
    let hex = |index| usize::from_str_radix(fields[index], 16).unwrap();
    let bytes = std::fs::read(image).unwrap();
    bytes[hex(at + 3)..hex(at + 3) + hex(at + 4)].to_vec()
}

#[test]
fn long_hex_fill_patterns_repeat_without_machine_word_truncation() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("start.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for partial in [false, true] {
        for inside in [false, true] {
            let script = if inside {
                "SECTIONS { .text 0x400000 : { *(.text) } .pad : { BYTE(0xee); FILL(0x0102030405060708090a); . += 23; } }"
            } else {
                "SECTIONS { .text 0x400000 : { *(.text) } .pad : { BYTE(0xee); . += 23; } =0x0102030405060708090a }"
            };
            let result = link(&t, &object, script, if partial { &["-r"] } else { &[] });
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let bytes = section_bytes(&t.path("image"), ".pad");
            let mut expected = vec![0xee];
            expected.extend((0..23).map(|index| (index % 10 + 1) as u8));
            assert_eq!(bytes, expected, "partial={partial} inside={inside}");
        }
    }
}

#[test]
fn output_section_readonly_and_type_attributes_reach_elf_headers() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "attrs.s",
        ".text\n.globl _start\n_start: ret\n.section .payload,\"aw\",@progbits\n.byte 7\n",
        &[],
    );
    // Expectations follow GNU ld 2.44: it rejects `(READONLY TYPE = ...)` as a
    // syntax error, and a bare `(TYPE = 7)` keeps the writable PROGBITS input's
    // type and flags; only the nested READONLY form retypes the section.
    let result = link(
        &t,
        &object,
        "SECTIONS { .payload (READONLY TYPE = SHT_NOTE) : { *(.payload) } }",
        &[],
    );
    assert!(!result.status.success());
    for (attrs, sh_type) in [
        ("(READONLY)", "PROGBITS"),
        ("(READONLY (TYPE = SHT_NOTE))", "NOTE"),
        ("(READONLY (TYPE = 7))", "NOTE"),
        ("(TYPE = 7)", "PROGBITS"),
    ] {
        let script = format!(
            "SECTIONS {{ .text 0x400000 : {{ *(.text) }} .payload {attrs} : {{ BYTE(1); *(.payload) }} }}"
        );
        let result = link(&t, &object, &script, &[]);
        assert!(
            result.status.success(),
            "{attrs}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let rows = readelf_stdout(&["-SW"], &t.path("image"));
        let row = rows.lines().find(|line| line.contains(".payload")).unwrap();
        let fields: Vec<_> = row.split_whitespace().collect();
        let at = fields
            .iter()
            .position(|field| *field == ".payload")
            .unwrap();
        assert_eq!(fields[at + 1], sh_type, "{rows}");
        assert_eq!(
            fields[at + 6].contains('W'),
            !attrs.contains("READONLY"),
            "{rows}"
        );
        assert_eq!(section_bytes(&t.path("image"), ".payload"), [1, 7]);
    }
}

fn loads(image: &Path) -> Vec<(u64, u64, u64, u64, u64, u64, bool)> {
    readelf_stdout(&["-lW"], image)
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.first() != Some(&"LOAD") {
                return None;
            }
            let hex = |index: usize| {
                u64::from_str_radix(fields[index].trim_start_matches("0x"), 16).unwrap()
            };
            Some((
                hex(1),
                hex(2),
                hex(3),
                hex(4),
                hex(5),
                hex(fields.len() - 1),
                fields.contains(&"E"),
            ))
        })
        .collect()
}

#[test]
fn script_loads_honor_alignment_larger_than_the_page() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "aligned.s",
        ".text\n.p2align 16\n.globl _start\n_start: ret\n",
        &[],
    );
    for declared in [false, true] {
        let script = if declared {
            "PHDRS { code PT_LOAD FLAGS(5); } SECTIONS { .text 0x410000 : { *(.text) } :code }"
        } else {
            "SECTIONS { .text 0x410000 : { *(.text) } }"
        };
        let result = link(&t, &object, script, &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        for (offset, vaddr, _, _, _, align, executable) in loads(&t.path("image")) {
            assert_eq!(offset % align, vaddr % align);
            if executable {
                assert!(align >= 65536, "{align:#x}");
            }
        }
    }
}

#[test]
fn declared_load_reserves_file_space_for_nobits_before_data() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("data.s", ".bss\n.zero 16\n.data\n.long 0x12345678\n", &[]);
    let script = "MEMORY { rom : ORIGIN = 0x10000, LENGTH = 0x10000 ram : ORIGIN = 0x20000, LENGTH = 0x10000 } PHDRS { data PT_LOAD FLAGS(6); } SECTIONS { .bss (NOLOAD) : { *(.bss) } >ram AT>rom :data .data : { *(.data) } >ram AT>rom :data load_data = LOADADDR(.data); }";
    let result = link(&t, &object, script, &[]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let image = t.path("image");
    let (offset, _, paddr, filesz, memsz, _, _) = loads(&image)[0];
    assert!(filesz >= 20 && memsz >= 20, "filesz={filesz} memsz={memsz}");
    assert_eq!(section_bytes(&image, ".data"), 0x12345678u32.to_le_bytes());
    let bytes = std::fs::read(&image).unwrap();
    assert_eq!(&bytes[offset as usize..offset as usize + 16], &[0; 16]);
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&image, "load_data"),
        paddr
    );
}

#[test]
fn separate_code_places_headers_in_their_own_readonly_load() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "code.s",
        ".text\n.globl _start\n_start: mov $60,%eax\n xor %edi,%edi\n syscall\n",
        &[],
    );
    let image = t.path("image");
    let result = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-z", "separate-code"])
        .arg(&object)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let loads = loads(&image);
    assert!(loads.len() >= 2);
    assert_eq!(loads[0].0, 0);
    assert!(!loads[0].6);
    assert!(loads.iter().skip(1).any(|load| load.6));
    assert!(Command::new(image).status().unwrap().success());
}

#[test]
fn ignored_empty_sections_keep_symbol_dot_separate_from_later_section_placement() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("empty.s", ".text\n.globl _start\n_start: ret\n", &[]);
    for aligned in [false, true] {
        let script = if aligned {
            "SECTIONS { .text 0x400000 : { *(.text) } .empty ALIGN(0x1000)+8 : { *(.missing) } . = ALIGN(8); after = .; .data : { BYTE(7); } }"
        } else {
            "SECTIONS { .text 0x400000 : { *(.text) } .empty 0x500000 : { *(.missing) } after = .; .data : { BYTE(7); } }"
        };
        let result = link(&t, &object, script, &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            bald_test_support_base::elf_tools::sym_addr(&t.path("image"), "after"),
            if aligned { 0x400008 } else { 0x400001 }
        );
    }
}

#[test]
fn alignof_next_section_uses_the_next_live_output_section() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "next.s",
        ".data\n.byte 1\n.section .bss,\"aw\",@nobits\n.p2align 5\n.zero 64\n",
        &[],
    );
    let result = link(
        &t,
        &object,
        "SECTIONS { .data 0x400000 : { *(.data) } .empty : { *(.missing) } . = ALIGN(ALIGNOF(NEXT_SECTION)); __bss_start = .; .bss : { *(.bss) } }",
        &[],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&t.path("image"), "__bss_start"),
        0x400020
    );
}

#[test]
fn commands_after_the_last_insert_run_before_the_default_layout() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("insert.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let result = link(
        &t,
        &object,
        "SECTIONS { .extra : { BYTE(0x42); } inside = .; } INSERT AFTER .text; trailing = .;",
        &[],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let image = t.path("image");
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&image, "trailing"),
        0
    );
    assert!(bald_test_support_base::elf_tools::sym_addr(&image, "inside") > 0x400000);
}

#[test]
fn declared_gnu_relro_uses_data_segment_bounds_instead_of_assigned_data() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("relro.s", ".text\n.globl _start\n_start: ret\n.section .data.rel.ro,\"aw\"\n.quad 1\n.data\n.quad 2\n", &[]);
    for bounds in [false, true] {
        let script = if bounds {
            "PHDRS { all PT_LOAD; lock PT_GNU_RELRO; } SECTIONS { .text 0x400000 : { *(.text) } :all . = DATA_SEGMENT_ALIGN(0x1000,0x1000); .protected : { *(.data.rel.ro) } :all . = DATA_SEGMENT_RELRO_END(0,.); .data : { *(.data) } :all :lock . = DATA_SEGMENT_END(.); }"
        } else {
            "PHDRS { all PT_LOAD; lock PT_GNU_RELRO; } SECTIONS { .text 0x400000 : { *(.text) } :all .data : { *(.data .data.rel.ro) } :all :lock }"
        };
        let result = link(&t, &object, script, &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let expected = t.path("gnu-relro");
        let result = Command::new("ld")
            .arg("-T")
            .arg(t.path("script.ld"))
            .arg(&object)
            .arg("-o")
            .arg(&expected)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let header = |path: &Path| {
            readelf_stdout(&["-lW"], path)
                .lines()
                .find(|line| {
                    line.trim_start()
                        .starts_with(if bounds { "GNU_RELRO" } else { "NULL" })
                })
                .unwrap()
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            header(&t.path("image")),
            header(&expected),
            "bounds={bounds}"
        );
    }
}

#[test]
fn partial_discard_omits_dead_globals_and_group_signatures() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("discard.s", ".text\n.globl _start\n_start: ret\n.section .data.dead,\"aw\"\n.globl dead_data\ndead_data: .quad 0\n.section .text.dead,\"axG\",@progbits,signature,comdat\n.globl dead_function\ndead_function: ret\n", &[]);
    let result = link(
        &t,
        &object,
        "SECTIONS { /DISCARD/ : { *(.data.dead .text.dead) } }",
        &["-r"],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let symbols = readelf_stdout(&["-sW"], &t.path("image"));
    for name in ["dead_data", "dead_function", "signature"] {
        assert!(
            !symbols
                .lines()
                .any(|line| line.split_whitespace().last() == Some(name)),
            "{symbols}"
        );
    }
}

#[test]
fn sorting_is_scoped_to_each_pattern_and_mixed_patterns_use_gnu_tree_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let first = t.obj("patterns1.s", ".section .r.b,\"a\"\n.p2align 2\n.byte 2\n.section .r.a,\"a\"\n.p2align 3\n.byte 1\n.section .r.c,\"a\"\n.byte 3\n.section .q.2,\"a\"\n.byte 12\n.section .q.1,\"a\"\n.byte 11\n.section .init,\"ax\"\n.byte 99\n.section .text.b,\"ax\"\n.byte 22\n.section .text.a,\"ax\"\n.byte 21\n", &[]);
    let second = t.obj("patterns2.s", ".section .r.d,\"a\"\n.byte 4\n.section .q.0,\"a\"\n.byte 10\n.section .q.3,\"a\"\n.byte 13\n", &[]);
    for (patterns, sort) in [
        ("SORT_BY_NAME(.r.*) .q.*", false),
        ("SORT_BY_ALIGNMENT(.r.*) SORT_BY_NAME(.q.*)", false),
        ("SORT_NONE(.r.*) SORT_BY_NAME(.q.*)", true),
        (".init .text.*", true),
    ] {
        let script = format!("SECTIONS {{ .out : {{ *({patterns}) }} }}");
        let mut flags = vec!["-r", second.to_str().unwrap()];
        if sort {
            flags.push("--sort-section=name");
        }
        let result = link(&t, &first, &script, &flags);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let expected = t.path("gnu-patterns");
        let result = Command::new("ld")
            .arg("-T")
            .arg(t.path("script.ld"))
            .args(&flags)
            .arg(&first)
            .arg("-o")
            .arg(&expected)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            section_bytes(&t.path("image"), ".out"),
            section_bytes(&expected, ".out"),
            "{patterns} sort={sort}"
        );
    }
}

#[test]
fn implicit_version_blocks_merge_with_earlier_versions_and_explicit_scripts_apply_once() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "implicit-version.s",
        ".text\n.globl alpha,beta,hidden\nalpha: ret\nbeta: ret\nhidden: ret\n",
        &[],
    );
    std::fs::write(t.path("base.ver"), "BASE { global: alpha; };\n").unwrap();
    for explicit in [false, true] {
        std::fs::write(
            t.path("implicit.ld"),
            format!(
                "VERSION {{ NEXT {{ global: beta; local: *; }} BASE; }} {}",
                if explicit {
                    format!("INPUT({})", object.display())
                } else {
                    String::new()
                }
            ),
        )
        .unwrap();
        let image = t.path("versions.so");
        let mut cmd = Command::new(bald_executable());
        cmd.env("BALD_CACHE", "off")
            .args(["--no-fork", "-shared", "--version-script"])
            .arg(t.path("base.ver"));
        if explicit {
            cmd.arg("-T");
        }
        cmd.arg(t.path("implicit.ld"));
        if !explicit {
            cmd.arg(&object);
        }
        let result = cmd.arg("-o").arg(&image).output().unwrap();
        assert!(
            result.status.success(),
            "explicit={explicit}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
        assert!(
            symbols.contains("alpha@@BASE") && symbols.contains("beta@@NEXT"),
            "{symbols}"
        );
        assert!(
            !symbols.lines().any(|line| line.ends_with(" hidden")),
            "{symbols}"
        );
    }
}

#[test]
fn implicit_startup_precedes_inputs_and_output_selects_the_artifact() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let ordinary = t.obj("ordinary.s", ".text\n.globl ordinary\nordinary: ret\n", &[]);
    let startup = t.obj(
        "startup.s",
        ".text\n.globl _start\n_start: mov $60,%eax; mov $42,%edi; syscall\n",
        &[],
    );
    std::fs::write(
        t.path("startup.ld"),
        format!("STARTUP({}) OUTPUT(selected.out)", startup.display()),
    )
    .unwrap();
    let link = |flags: &[&str]| {
        let result = Command::new(bald_executable())
            .current_dir(t.path(""))
            .env("BALD_CACHE", "off")
            .arg("--no-fork")
            .arg(&ordinary)
            .args(flags)
            .arg(t.path("startup.ld"))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{flags:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    // GNU ld 2.44 ignores STARTUP and OUTPUT in a positional (implicit) script:
    // it writes a.out without the startup object. Under -T it honors both.
    link(&[]);
    assert!(t.path("a.out").exists() && !t.path("selected.out").exists());
    std::fs::remove_file(t.path("a.out")).unwrap();
    link(&["-T"]);
    let image = t.path("selected.out");
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
    assert!(
        bald_test_support_base::elf_tools::sym_addr(&image, "_start")
            < bald_test_support_base::elf_tools::sym_addr(&image, "ordinary")
    );
    assert!(!t.path("a.out").exists());
    link(&["-o", "a.out", "-T"]);
    assert!(t.path("a.out").exists());
}

#[test]
fn implicit_common_allocation_and_no_cross_refs_directives_apply() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "implicit-common.s",
        ".text\n.globl _start\n_start: ret\n.comm common,8,8\n.data\n.quad common\n",
        &[],
    );
    for (directive, flags) in [
        ("FORCE_COMMON_ALLOCATION", vec!["-r"]),
        ("INHIBIT_COMMON_ALLOCATION", vec!["-shared"]),
    ] {
        std::fs::write(t.path("common.ld"), directive).unwrap();
        let image = t.path("common.out");
        let result = Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .arg("--no-fork")
            .args(&flags)
            .arg(&object)
            .arg(t.path("common.ld"))
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let symbols = readelf_stdout(&["-sW"], &image);
        let symbol = symbols
            .lines()
            .find(|line| line.ends_with(" common"))
            .unwrap();
        assert!(!symbol.contains(" COM "), "{symbols}");
        assert_eq!(
            symbol.contains(" UND "),
            directive.starts_with("INHIBIT"),
            "{symbols}"
        );
    }
    let object = t.obj(
        "cross.s",
        ".text\n.globl _start\n_start: .quad data_target\n.data\ndata_target: .quad 0\n",
        &[],
    );
    std::fs::write(t.path("cross.ld"), "NOCROSSREFS(.text .data)").unwrap();
    let result = Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .arg("--no-fork")
        .arg(&object)
        .arg(t.path("cross.ld"))
        .arg("-o")
        .arg(t.path("cross.out"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("NOCROSSREFS"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn lld_ignores_empty_output_addresses_for_both_symbols_and_sections() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("lld-empty.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let script = t.path("lld-empty.ld");
    std::fs::write(&script, "SECTIONS { .text 0x400000 : { *(.text) } .empty 0x500000 : { *(.missing) } after = .; .data : { BYTE(7); } }").unwrap();
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    let image = t.path("lld-empty");
    let result = Command::new(&lld)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-T"])
        .arg(script)
        .arg(object)
        .arg("-o")
        .arg(&image)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        bald_test_support_base::elf_tools::sym_addr(&image, "after"),
        0x400001
    );
    let sections = readelf_stdout(&["-SW"], &image);
    let row = sections
        .lines()
        .find(|line| line.contains(".data "))
        .unwrap();
    assert!(row.contains("0000000000400001"), "{row}");
}

fn assert_linked(result: &Output) {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn section_row(image: &Path, name: &str) -> Vec<String> {
    let rows = readelf_stdout(&["-SW"], image);
    let row = rows
        .lines()
        .find(|line| line.split_whitespace().any(|field| field == name))
        .unwrap_or_else(|| panic!("{name} missing: {rows}"));
    let fields: Vec<_> = row.split_whitespace().map(String::from).collect();
    let at = fields.iter().position(|field| field == name).unwrap();
    fields[at..].to_vec()
}

#[test]
fn overlay_subalign_applies_to_every_member() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "overlay.s",
        ".text\n.globl _start\n_start: ret\n.section .a,\"ax\"\n.byte 1\n.section .b,\"ax\"\n.byte 2\n",
        &[],
    );
    let script = "MEMORY { RAM : ORIGIN = 0x1000, LENGTH = 0x10000 }
        SECTIONS { .text : { *(.text) } > RAM
        OVERLAY : AT (0x1100) SUBALIGN(32) { .a { *(.a) } .b { *(.b) } } > RAM }";
    assert_linked(&link(&t, &object, script, &[]));
    for name in [".a", ".b"] {
        let row = section_row(&t.path("image"), name);
        assert_eq!(row[2], "0000000000001020", "{row:?}");
        assert_eq!(row.last().unwrap(), "32", "{row:?}");
    }
    let loads = loads(&t.path("image"));
    assert!(
        loads
            .iter()
            .any(|load| load.1 == 0x1020 && load.2 == 0x1100),
        "{loads:?}"
    );
    assert!(
        loads
            .iter()
            .any(|load| load.1 == 0x1020 && load.2 == 0x1101),
        "{loads:?}"
    );
}

#[test]
fn raw_output_leaves_noload_unallocated_and_explicit_oformat_wins() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "raw.s",
        ".text\n.globl _start\n_start: ret\n.data\n.ascii \"hi\"\n",
        &[],
    );
    let sections = "SECTIONS { .text 0x100 : { *(.text) } .nl (NOLOAD) : { . += 0x40; } .data : { *(.data) } }";
    // A raw image is no ELF: GNU ld leaves its NOLOAD sections unallocated,
    // so `.data` follows `.text` directly.
    let expected = [0xc3, b'h', b'i'];
    for (script, flags) in [
        (sections.to_string(), &["--oformat", "binary"][..]),
        (format!("OUTPUT_FORMAT(binary) {sections}"), &[][..]),
    ] {
        assert_linked(&link(&t, &object, &script, flags));
        assert_eq!(std::fs::read(t.path("image")).unwrap(), expected);
    }
    let cursor_script = "SECTIONS { .text 0x100 : { *(.text) } .nl (NOLOAD) : { . += 0x40; } end = .; .data : { LONG(end) } }";
    assert_linked(&link(&t, &object, cursor_script, &["--oformat", "binary"]));
    assert_eq!(
        &std::fs::read(t.path("image")).unwrap()[..5],
        &[0xc3, 0x41, 1, 0, 0]
    );
    let explicit = "SECTIONS { .text 0x100 : { *(.text) } .nl (NOLOAD) : { . += 0x40; } .data ALIGN(16) : { BYTE(7) } /DISCARD/ : { *(.data) } }";
    assert_linked(&link(&t, &object, explicit, &["--oformat", "binary"]));
    let bytes = std::fs::read(t.path("image")).unwrap();
    assert_eq!(bytes.len(), 0x51);
    assert_eq!(bytes[0x50], 7);
    // `--oformat` names the output format even against the script's.
    let script = format!("OUTPUT_FORMAT(binary) {sections}");
    assert_linked(&link(&t, &object, &script, &["--oformat", "elf64-x86-64"]));
    assert!(
        std::fs::read(t.path("image"))
            .unwrap()
            .starts_with(b"\x7fELF")
    );
    assert_eq!(
        section_row(&t.path("image"), ".data")[2],
        "0000000000000141"
    );
}

#[test]
fn code_fill_restarts_after_script_data_in_code() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "fill.s",
        ".text\n.globl _start\n_start: ret\n.section .text.b,\"ax\"\nint3\n",
        &[],
    );
    let script = "SECTIONS { .text 0x1000 : { *(.text) BYTE(1) . = ALIGN(8); BYTE(2) . = ALIGN(8); *(.text.b) } }";
    let expected = [
        0xc3, 0x01, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x02, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00,
        0x00, 0xcc,
    ];
    // The second link rewrites the first's output in place.
    for _ in 0..2 {
        assert_linked(&link(&t, &object, script, &[]));
        assert_eq!(section_bytes(&t.path("image"), ".text"), expected);
    }
}

#[test]
fn absolute_script_expressions_take_no_relative_relocation_in_pie() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "pie.s",
        ".text\n.globl _start\n_start: ret\n.data\n.globl dv\ndv: .quad 0\n\
         .section .data.rel,\"aw\"\n.quad sa, sb, sc, sd, se, sf\n",
        &[],
    );
    let script = t.path("assign.ld");
    std::fs::write(
        &script,
        "sa = ABSOLUTE(_start); sb = LOADADDR(.data); sc = MAX(_start, 1); \
         sd = _start * 2; se = 0 - _start; sf = dv + 8;",
    )
    .unwrap();
    // GNU treats these positional assignments as absolute; LLD preserves the
    // image-relative provenance of `dv + 8`.
    for (flavor, expected) in [(Vec::new(), 0), (vec!["-flavor", "gnu"], 1)] {
        let image = t.path("pie");
        let result = Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .args(flavor)
            .args(["--no-fork", "-pie"])
            .arg(&object)
            .arg(&script)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert_linked(&result);
        let relocations = readelf_stdout(&["-rW"], &image);
        let relative = relocations
            .lines()
            .filter(|line| line.contains("R_X86_64_RELATIVE"))
            .count();
        assert_eq!(relative, expected, "{relocations}");
    }
}

#[test]
fn keep_after_an_earlier_matching_pattern_still_roots_the_section() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "keep.s",
        ".text\n.globl _start\n_start: ret\n\
         .section .text.unref,\"ax\",@progbits\n.globl unref\nunref: ret\n\
         .section .text.kg,\"axG\",@progbits,grpk,comdat\n.globl kgfn\nkgfn: ret\n\
         .section .data.kg,\"awG\",@progbits,grpk,comdat\n.globl kgdata\nkgdata: .long 7\n",
        &[],
    );
    let head = "SECTIONS { . = 0x400000 + SIZEOF_HEADERS;";
    let tail = ".data : { *(.data*) } }";
    // GNU ld and ld.lld keep whatever any KEEP names, even a section an
    // earlier pattern (or an earlier output section) already claims.
    for (body, kept) in [
        (
            ".text : { *(.text .text.*) KEEP(*(.text.unref)) }",
            &["unref"][..],
        ),
        (
            ".text : { *(.text .text.*) KEEP(*(.text.kg)) }",
            &["kgfn", "kgdata"],
        ),
        (
            ".text : { *(.text .text.*) } .kept : { KEEP(*(.text.unref)) }",
            &["unref"],
        ),
    ] {
        let result = link(
            &t,
            &object,
            &format!("{head} {body} {tail}"),
            &["--gc-sections"],
        );
        assert_linked(&result);
        let symbols = readelf_stdout(&["-sW"], &t.path("image"));
        for name in kept {
            assert!(
                symbols
                    .lines()
                    .any(|line| line.ends_with(&format!(" {name}"))),
                "{body}: {name} dropped\n{symbols}"
            );
        }
    }
    // Without a KEEP the sections are still collected.
    let result = link(
        &t,
        &object,
        &format!("{head} .text : {{ *(.text .text.*) }} {tail}"),
        &["--gc-sections"],
    );
    assert_linked(&result);
    let symbols = readelf_stdout(&["-sW"], &t.path("image"));
    assert!(!symbols.contains(" unref"), "{symbols}");
}
