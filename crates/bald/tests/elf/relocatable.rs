#![cfg(not(windows))]

//! ELF end-to-end tests: relocatable.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::readelf_stdout;
use bald_test_support_dynamic::driver::{
    compile_with, dynsym_defines, readelf_ok, run_with_library_path, with_bald, with_bald_in_dir,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Compile `src` to an LTO-only (`-fno-fat-lto-objects`) object `name.o`.
fn lto_object(t: &TestDir, name: &str, src: &str) -> PathBuf {
    let flags = ["-O2", "-flto", "-fno-fat-lto-objects"];
    compile_with(t, "gcc", &flags, &format!("{name}.c"), src)
}

#[test]
fn gnu_extensions_claim_the_gnu_osabi() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // IFUNC is only decodable under the GNU OS/ABI, which a program using no
    // GNU extension must not claim.
    let t = TestDir::new();
    std::fs::write(
        t.path("ifunc.c"),
        "static int real_impl(int x) { return x + 1; }\n\
         static void *resolver(void) { void *p = (void *)(real_impl); __asm__(\"\" : \"+r\"(p)); return p; }\n\
         int fn(int) __attribute__((ifunc(\"resolver\")));\n\
         int main(void) { return fn(41) == 42 ? 0 : 1; }\n",
    )
    .unwrap();
    std::fs::write(t.path("plain.c"), "int main(void) { return 0; }\n").unwrap();
    with_bald_in_dir(&t, "gcc", &["-O1", "-o", "ifunc.out", "ifunc.c"]);
    with_bald_in_dir(&t, "gcc", &["-O1", "-o", "plain.out", "plain.c"]);

    let osabi = |exe: &str| -> String {
        readelf_stdout(&["-hW"], &t.path(exe))
            .lines()
            .find(|l| l.contains("OS/ABI"))
            .map(|l| l.split(':').nth(1).unwrap().trim().to_string())
            .expect("no OS/ABI line")
    };
    assert_eq!(osabi("ifunc.out"), "UNIX - GNU");
    assert_eq!(
        osabi("plain.out"),
        "UNIX - System V",
        "a program using no GNU extension must not claim the GNU ABI"
    );

    assert!(
        readelf_stdout(&["-sW"], &t.path("ifunc.out")).contains("IFUNC"),
        "the ifunc symbol is still undecodable"
    );
    assert_eq!(run(&t.path("ifunc.out")).status.code(), Some(0));
}

/// GNU ld's `--force-group-allocation` and `FORCE_GROUP_ALLOCATION`: a
/// relocatable output keeps one copy of each COMDAT group's members, as
/// always, but as ordinary sections, writing no SHT_GROUP and no SHF_GROUP.
#[test]
fn force_group_allocation_writes_no_groups() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("g1.s", ".section .text.f,\"axG\",@progbits,f,comdat\n.globl f\nf: ret\n.section .data.d,\"awG\",@progbits,f,comdat\n.quad 1\n.text\n.globl a\na: call f\n", &[]);
    t.compile("g2.s", ".section .text.f,\"axG\",@progbits,f,comdat\n.globl f\nf: ret\n.section .data.d,\"awG\",@progbits,f,comdat\n.quad 1\n.text\n.globl b\nb: call f\n", &[]);
    let script = t.path("force.ld");
    std::fs::write(&script, "FORCE_GROUP_ALLOCATION\n").unwrap();
    let sections = |object: &Path| readelf_stdout(&["-SW"], object);
    let grouped = t.link_ok(&["-r"]);
    assert!(
        sections(&grouped).contains("GROUP"),
        "{}",
        sections(&grouped)
    );
    for args in [
        &["-r", "--force-group-allocation"][..],
        &["-r", "-T", script.to_str().unwrap()][..],
    ] {
        let object = t.link_ok(args);
        let table = sections(&object);
        assert!(!table.contains("GROUP"), "{args:?}: {table}");
        let text_f = table
            .lines()
            .find(|line| line.contains(" .text.f "))
            .unwrap();
        assert!(
            text_f.contains(" AX ") && !text_f.contains("AXG"),
            "{text_f}"
        );
        assert_eq!(table.matches(" .text.f ").count(), 1, "{table}");
    }
}

#[test]
fn relocatable_output_keeps_merge_flags() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // A -r output must keep SHF_MERGE|SHF_STRINGS so the final link can
    // deduplicate what the partial link bundled.
    let t = TestDir::new();
    let literal = "a_long_shared_string_literal_here";
    for (name, func) in [("s1.c", "p1"), ("s2.c", "p2")] {
        std::fs::write(
            t.path(name),
            format!("const char *{func}(void) {{ return \"{literal}\"; }}\n"),
        )
        .unwrap();
    }
    std::fs::write(
        t.path("main.c"),
        "#include <stdio.h>\n\
         const char *p1(void); const char *p2(void);\n\
         int main(void) { printf(\"%s%s\\n\", p1(), p2()); return 0; }\n",
    )
    .unwrap();
    with_bald_in_dir(
        &t,
        "gcc",
        &["-O1", "-r", "-nostdlib", "-o", "stage.o", "s1.c", "s2.c"],
    );

    let sections = readelf_stdout(&["-SW"], &t.path("stage.o"));
    let merge_line = sections
        .lines()
        .find(|l| l.contains(".rodata.str"))
        .unwrap_or_else(|| panic!("no mergeable string section:\n{sections}"));
    assert!(
        merge_line.contains("MS"),
        "the partial link dropped SHF_MERGE|SHF_STRINGS: {merge_line}"
    );

    with_bald_in_dir(&t, "gcc", &["-O1", "-o", "staged.out", "main.c", "stage.o"]);
    let rodata: u64 = readelf_stdout(&["-SW"], &t.path("staged.out"))
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some(".rodata"))
        .and_then(|l| u64::from_str_radix(l.split_whitespace().nth(5)?, 16).ok())
        .expect("no .rodata in the final image");
    assert!(
        rodata < 2 * literal.len() as u64,
        ".rodata is {rodata} bytes — both copies of the literal survived"
    );
    assert_eq!(run(&t.path("staged.out")).status.code(), Some(0));
}

#[test]
fn relocatable_output_drops_merge_flags_its_inputs_disagree_on() {
    if !elf_x86_64_host() {
        return;
    }
    // As in ld: a plain input joining mergeable strings, or merge inputs of
    // different entry sizes, leave a plain section (lld refuses the others).
    let t = TestDir::new();
    let sources = [
        (
            "m1.s",
            ".section .rodata.x,\"aMS\",@progbits,1\n.asciz \"hi\"\n",
        ),
        (
            "m2.s",
            ".section .rodata.x,\"a\"\n.byte 1,2\n.section .rodata.y,\"aM\",@progbits,4\n.long 1\n",
        ),
        ("m3.s", ".section .rodata.y,\"aM\",@progbits,8\n.quad 2\n"),
    ];
    for (name, text) in sources {
        std::fs::write(t.path(name), text).unwrap();
    }
    let args = ["-r", "-nostdlib", "-o", "mixed.o", "m1.s", "m2.s", "m3.s"];
    with_bald_in_dir(&t, "gcc", &args);
    let sections = readelf_stdout(&["-SW"], &t.path("mixed.o"));
    for name in [".rodata.x", ".rodata.y"] {
        let line = (sections.lines())
            .find(|l| l.split_whitespace().any(|field| field == name))
            .unwrap_or_else(|| panic!("no {name}:\n{sections}"));
        assert!(!line.contains(" AM"), "{name} kept SHF_MERGE: {line}");
    }
}

#[test]
fn relocatable_output_keeps_function_section_granularity() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // A -r output that fuses function sections leaves a final --gc-sections
    // nothing to collect.
    let t = TestDir::new();
    std::fs::write(
        t.path("lib.c"),
        "#include <stdio.h>\n\
         void used_one(void) { puts(\"used_one\"); }\n\
         void dead_alpha(void) { puts(\"dead_alpha\"); }\n\
         void dead_beta(void) { puts(\"dead_beta\"); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("main.c"),
        "void used_one(void);\nint main(void) { used_one(); return 0; }\n",
    )
    .unwrap();
    let gcc = |args: &[&str]| {
        let flags = ["-O1", "-ffunction-sections", "-fdata-sections"];
        with_bald_in_dir(&t, "gcc", &[&flags[..], args].concat());
    };
    gcc(&["-r", "-nostdlib", "-o", "stage.o", "lib.c"]);
    let sections = readelf_stdout(&["-SW"], &t.path("stage.o"));
    assert!(
        sections.contains(".text.dead_alpha") && sections.contains(".text.used_one"),
        "the partial link fused the function sections:\n{sections}"
    );

    gcc(&["-o", "gc.out", "main.c", "stage.o", "-Wl,--gc-sections"]);
    let syms = Command::new("nm").arg(t.path("gc.out")).output().unwrap();
    let syms = String::from_utf8_lossy(&syms.stdout);
    assert!(
        !syms.contains("dead_alpha") && !syms.contains("dead_beta"),
        "--gc-sections could not collect through the staged object"
    );
    assert!(syms.contains("used_one"));
    assert_eq!(run(&t.path("gc.out")).status.code(), Some(0));
}

#[test]
fn relocatable_output_past_65k_sections_uses_extended_indices() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // Past SHN_LORESERVE, e_shnum, e_shstrndx and st_shndx escape into
    // section header 0 and .symtab_shndx.
    let t = TestDir::new();
    let count = 66_000;
    let mut asm = String::with_capacity(count * 48);
    for i in 0..count {
        asm.push_str(&format!(
            ".section .text.f{i},\"ax\",@progbits\n.globl f{i}\nf{i}: ret\n"
        ));
    }
    std::fs::write(t.path("many.s"), asm).unwrap();
    let assembled = Command::new("as")
        .args(["-o", "many.o", "many.s"])
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert!(assembled.status.success());

    with_bald_in_dir(&t, "gcc", &["-r", "-nostdlib", "-o", "stage.o", "many.o"]);

    let headers = readelf_stdout(&["-hSW"], &t.path("stage.o"));
    // readelf prints `0 (66009)` for an escaped e_shnum and `65535 (66007)`
    // for an escaped e_shstrndx.
    let field = |label: &str| -> (u64, u64) {
        let line = headers
            .lines()
            .find(|l| l.contains(label))
            .unwrap_or_else(|| panic!("no {label} line in:\n{headers}"));
        let (stated, escaped) = line.rsplit_once('(').unwrap();
        (
            stated.split_whitespace().last().unwrap().parse().unwrap(),
            escaped.trim_end_matches(')').trim().parse().unwrap(),
        )
    };
    let (stated_shnum, real_shnum) = field("Number of section headers");
    assert_eq!(stated_shnum, 0, "e_shnum should escape into section 0");
    assert!(real_shnum > count as u64, "lost sections: {real_shnum}");
    let (stated_shstrndx, real_shstrndx) = field("Section header string table index");
    assert_eq!(
        stated_shstrndx,
        u64::from(0xffffu16),
        "e_shstrndx should be SHN_XINDEX"
    );
    assert!(
        real_shstrndx > count as u64,
        "bad .shstrtab index: {real_shstrndx}"
    );
    assert_eq!(
        headers.matches("SYMTAB SECTION INDICES").count(),
        1,
        "expected exactly one .symtab_shndx — a copied-forward input table is stale"
    );

    // A linker must be able to read the encoding back.
    std::fs::write(
        t.path("m.c"),
        "int f0(void);\nint main(void) { f0(); return 0; }\n",
    )
    .unwrap();
    with_bald_in_dir(&t, "gcc", &["-O1", "-o", "big.out", "m.c", "stage.o"]);
    assert_eq!(run(&t.path("big.out")).status.code(), Some(0));
}

/// A final link past SHN_LORESERVE output sections: `.symtab` names a
/// symbol in a high section with SHN_XINDEX and its `.symtab_shndx` entry,
/// where it used to take a clamped index in the reserved range (SHN_ABS,
/// SHN_COMMON, ...), and `.dynsym`, which has no such table, says
/// SHN_XINDEX, as lld writes it, rather than a reserved value the loader
/// read as absolute.
#[test]
fn final_link_past_65k_sections_uses_extended_symbol_indices() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let count = 66_000;
    let mut asm = String::with_capacity(count * 64);
    for i in 0..count {
        asm.push_str(&format!(
            ".section sec{i},\"a\",@progbits\n.globl o{i}\no{i}:\n.byte {}\n",
            i & 0xff
        ));
    }
    asm.push_str(
        ".text\n.globl _start\n_start:\nmovzbl o65999(%rip), %edi\nmovl $60, %eax\nsyscall\n",
    );
    std::fs::write(t.path("many.s"), asm).unwrap();
    let assembled = Command::new("as")
        .args(["-o", "many.o", "many.s"])
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    assert!(assembled.status.success());
    for (out, args) in [
        ("exe", &["-static"][..]),
        ("lib.so", &["-shared", "-Bsymbolic"][..]),
    ] {
        let linked = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(args)
            .arg("-o")
            .arg(t.path(out))
            .arg(t.path("many.o"))
            .output()
            .unwrap();
        assert!(
            linked.status.success(),
            "{}",
            String::from_utf8_lossy(&linked.stderr)
        );
    }
    assert_eq!(run(&t.path("exe")).status.code(), Some(65_999 & 0xff));
    for (out, table) in [("exe", "-s"), ("lib.so", "--dyn-syms")] {
        let sections = readelf_stdout(&["-SW"], &t.path(out));
        let index: std::collections::HashMap<&str, u64> = sections
            .lines()
            .filter_map(|line| {
                let (number, rest) = line.trim_start().strip_prefix('[')?.split_once(']')?;
                Some((rest.split_whitespace().next()?, number.trim().parse().ok()?))
            })
            .collect();
        let symbols = readelf_stdout(&["-W", table], &t.path(out));
        let mut high = 0;
        for line in symbols.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let Some(number) = fields.last().and_then(|name| name.strip_prefix('o')) else {
                continue;
            };
            let Some(&section) = index.get(format!("sec{number}").as_str()) else {
                continue;
            };
            let expected = if section < 0xff00 || table == "-s" {
                section.to_string()
            } else {
                "RSV[0xffff]".to_string()
            };
            high += usize::from(section >= 0xff00);
            assert_eq!(fields[6], expected, "{out}: {line}");
        }
        assert!(high > 0, "{out}: no symbol past SHN_LORESERVE");
    }
}

#[test]
fn relocatable_output_keeps_init_priority_section_names() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // `.init_array.NNNNN` is the final link's sort key, so -r must keep it.
    let t = TestDir::new();
    std::fs::write(
        t.path("prio.c"),
        "#include <stdio.h>\n\
         __attribute__((constructor(101))) static void first(void) { puts(\"first\"); }\n\
         __attribute__((constructor(500))) static void last(void) { puts(\"last\"); }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("plain.c"),
        "#include <stdio.h>\n\
         __attribute__((constructor)) static void plain(void) { puts(\"plain\"); }\n",
    )
    .unwrap();
    std::fs::write(t.path("main.c"), "int main(void) { return 0; }\n").unwrap();

    with_bald_in_dir(
        &t,
        "gcc",
        &["-O1", "-r", "-nostdlib", "-o", "stage.o", "prio.c"],
    );
    let sections = readelf_stdout(&["-SW"], &t.path("stage.o"));
    assert!(
        sections.contains(".init_array.00101") && sections.contains(".init_array.00500"),
        "the partial link spent the priorities:\n{sections}"
    );

    // Priority wins over a plain constructor that comes first on the line.
    with_bald_in_dir(
        &t,
        "gcc",
        &["-O1", "-o", "prio.out", "main.c", "plain.c", "stage.o"],
    );
    let out = run(&t.path("prio.out"));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["first", "last", "plain"],
        "constructors ran out of priority order"
    );
}

#[test]
fn no_eh_frame_hdr_drops_the_index_and_its_segment() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // --no-eh-frame-hdr drops .eh_frame_hdr and PT_GNU_EH_FRAME but keeps
    // .eh_frame, and the output is still a valid ELF file.
    let t = TestDir::new();
    let src = t.path("unwind.c");
    std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();

    let build = |name: &str, extra: &[&str]| -> PathBuf {
        let exe = t.path(name);
        output_ok(
            with_bald("gcc", &t)
                .args(["-O1", "-o"])
                .arg(&exe)
                .arg(&src)
                .args(extra),
            "gcc",
        );
        exe
    };
    let plain = build("plain.out", &[]);
    let bare = build("bare.out", &["-Wl,--no-eh-frame-hdr"]);

    let with = readelf_ok(&["-SWlh"], &plain);
    let without = readelf_ok(&["-SWlh"], &bare);
    assert!(with.contains(".eh_frame_hdr") && with.contains("GNU_EH_FRAME"));
    assert!(
        !without.contains(".eh_frame_hdr") && !without.contains("GNU_EH_FRAME"),
        "the index survived --no-eh-frame-hdr:\n{without}"
    );
    assert!(without.contains(".eh_frame"));
    let phnum = |text: &str| -> u32 {
        text.lines()
            .find(|l| l.contains("Number of program headers"))
            .and_then(|l| l.rsplit(' ').next().unwrap().parse().ok())
            .unwrap()
    };
    assert_eq!(
        phnum(&without) + 1,
        phnum(&with),
        "exactly one program header should disappear"
    );
    assert_eq!(run(&bare).status.code(), Some(0));
}

#[test]
fn section_start_places_a_section_without_padding_the_file() {
    // Like GNU ld, an explicitly placed section gets a LOAD segment of its
    // own instead of the gap being written to the file.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("placed.c");
    std::fs::write(
        &src,
        "__attribute__((section(\".mysec\"))) int placed_var = 42;\n\
         int main(void) { return placed_var == 42 ? 0 : 1; }\n",
    )
    .unwrap();
    let exe = t.path("placed.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O1", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg("-Wl,--section-start=.mysec=0x800000"),
        "gcc",
    );
    let text = readelf_stdout(&["-SW"], &exe);
    assert!(
        text.lines().any(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            f.iter()
                .position(|c| *c == ".mysec")
                .and_then(|at| f.get(at + 2))
                .is_some_and(|addr| addr.trim_start_matches('0') == "800000")
        }),
        "the section did not land at the requested address:\n{text}"
    );
    let size = std::fs::metadata(&exe).unwrap().len();
    assert!(
        size < 1 << 20,
        "the gap was written to the file: {size} bytes"
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // An address on the headers' page is refused. (A PIE's -Ttext=0x1000
    // links, as in lld: the text's LOAD carries the headers.)
    let low = with_bald("gcc", &t)
        .args(["-O1", "-o"])
        .arg(t.path("low.out"))
        .arg(&src)
        .arg("-Wl,-Ttext=0x100")
        .output()
        .unwrap();
    assert!(
        !low.status.success(),
        "an overlapping address must be refused"
    );
}

#[test]
fn spare_dynamic_tags_reserves_room_past_the_terminator() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("spare.c");
    std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();
    let size_with = |spare: u32| -> u64 {
        let exe = t.path("spare.out");
        output_ok(
            with_bald("gcc", &t)
                .args(["-O1", "-o"])
                .arg(&exe)
                .arg(&src)
                .arg(format!("-Wl,--spare-dynamic-tags={spare}")),
            "gcc",
        );
        assert_eq!(
            run(&exe).status.code(),
            Some(0),
            "a padded .dynamic must still load"
        );
        readelf_stdout(&["-SW"], &exe)
            .lines()
            .find_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let at = f.iter().position(|c| *c == ".dynamic")?;
                u64::from_str_radix(f.get(at + 4)?, 16).ok()
            })
            .expect("no .dynamic section")
    };
    let none = size_with(0);
    let twelve = size_with(12);
    assert_eq!(
        twelve - none,
        12 * 16,
        "each spare tag is one 16-byte Elf64_Dyn"
    );
}

#[test]
fn unresolved_symbols_modes_match_gnu() {
    // As in GNU ld, report-all and ignore-in-shared-libs both reject an
    // object's undefined reference even when linking a shared library.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("undef.c");
    std::fs::write(
        &src,
        "extern int nowhere(void);\nint main(void) { return nowhere(); }\n",
    )
    .unwrap();
    let obj = t.path("undef.o");
    output_ok(
        Command::new("gcc")
            .args(["-O1", "-fpic", "-c", "-o"])
            .arg(&obj)
            .arg(&src),
        "gcc",
    );
    let links = |mode: &str, shared: bool| -> bool {
        let out = t.path(if shared { "u.so" } else { "u.out" });
        let mut cmd = with_bald("gcc", &t);
        cmd.arg("-O1");
        if shared {
            cmd.arg("-shared");
        }
        cmd.arg("-o")
            .arg(&out)
            .arg(&obj)
            .arg(format!("-Wl,--unresolved-symbols={mode}"))
            .output()
            .unwrap()
            .status
            .success()
    };
    for (mode, expected) in [
        ("ignore-all", true),
        ("ignore-in-object-files", true),
        ("report-all", false),
        ("ignore-in-shared-libs", false),
    ] {
        assert_eq!(links(mode, false), expected, "executable, {mode}");
        assert_eq!(links(mode, true), expected, "shared library, {mode}");
    }
}

#[test]
fn gc_sections_keeps_the_personality_reference_alive() {
    // The `DW.ref.*` personality pointer is referenced only from a CIE, and
    // --gc-sections must still treat that as an edge.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("unwind.cc");
    std::fs::write(
        &src,
        "struct E { int v; };\n\
         int deep(int n) { if (n == 0) throw E{7}; return deep(n - 1); }\n\
         int main() { try { deep(3); } catch (const E &e) { return e.v == 7 ? 0 : 1; }\n\
           return 2; }\n",
    )
    .unwrap();
    let exe = t.path("unwind.out");
    output_ok(
        with_bald("g++", &t)
            .args([
                "-O1",
                "-ffunction-sections",
                "-fdata-sections",
                "-Wl,--gc-sections",
                "-o",
            ])
            .arg(&exe)
            .arg(&src),
        "g++",
    );
    let syms = Command::new("nm").arg(&exe).output().unwrap();
    assert!(
        String::from_utf8_lossy(&syms.stdout).contains("DW.ref.__gxx_personality_v0"),
        "the collector took the personality reference the CIE points at"
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(0),
        "throwing through a collected image must still find its handler"
    );
}

#[test]
fn tlsdesc_relaxes_from_any_register_and_defines_the_module_base() {
    // GCC's gnu2 dialect may load the descriptor into any register before
    // moving it to %rax, and local-dynamic code names `_TLS_MODULE_BASE_`.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("tlsdesc.c");
    std::fs::write(
        &src,
        "#include <pthread.h>\n\
         __attribute__((tls_model(\"local-dynamic\"))) __thread int ld_a = 5;\n\
         __attribute__((tls_model(\"local-dynamic\"))) __thread int ld_b = 6;\n\
         __attribute__((tls_model(\"global-dynamic\"))) __thread int gd_a = 7;\n\
         static void *worker(void *p) {\n\
           (void)p; ld_a += 1; ld_b += 2; gd_a += 3;\n\
           return (void *)(long)(ld_a + ld_b + gd_a);\n\
         }\n\
         int main(void) {\n\
           pthread_t th; void *r;\n\
           pthread_create(&th, 0, worker, 0);\n\
           pthread_join(th, &r);\n\
           return (long)r == 24 ? 0 : 1;\n\
         }\n",
    )
    .unwrap();
    let exe = t.path("tlsdesc.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O1", "-mtls-dialect=gnu2", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg("-lpthread"),
        "gnu2 TLS descriptor link",
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(0),
        "each thread must see its own copy at the right offsets"
    );
}

#[test]
fn driver_run_relocatable_lto_link_survives_pass_through_libraries() {
    // GCC's `-flto -r` passes -plugin-opt=-pass-through=-lgcc_s, which a
    // relocatable link must not materialize as a shared-object input.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let a = lto_object(&t, "rel_a", "int part_a(void) { return 4; }\n");
    let b = lto_object(
        &t,
        "rel_b",
        "int part_a(void);\nint part_b(void) { return part_a() + 3; }\n",
    );
    let partial = t.path("partial.o");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-r", "-o"])
            .arg(&partial)
            .arg(&a)
            .arg(&b),
        "driver-run relocatable LTO link",
    );

    let main = t.path("rel_main.c");
    std::fs::write(
        &main,
        "int part_b(void);\nint main(void) { return part_b() - 7; }\n",
    )
    .unwrap();
    let exe = t.path("rel.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .arg(&main)
            .arg(&partial),
        "gcc",
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn wrap_reaches_definitions_the_plugin_owns() {
    // --wrap renames after LTO resolution: `__wrap_X` and the real `X` must
    // stay plugin roots, and an archive member defining `X` must be extracted.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let wrapper = lto_object(
        &t,
        "wrapper",
        "int __real_wtarget(void);\nint __wrap_wtarget(void) { return __real_wtarget() + 10; }\n",
    );
    let member = lto_object(&t, "member", "int wtarget(void) { return 5; }\n");
    let archive = t.path("libwrapped.a");
    let out = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&member)
        .output()
        .unwrap();
    assert!(out.status.success());

    // The reference lives in an ordinary object, so it survives to the link.
    let main = t.path("wmain.c");
    std::fs::write(
        &main,
        "extern int wtarget(void);\nint main(void) { return wtarget(); }\n",
    )
    .unwrap();
    let main_object = t.path("wmain.o");
    let out = Command::new("gcc")
        .args(["-O2", "-c", "-o"])
        .arg(&main_object)
        .arg(&main)
        .output()
        .unwrap();
    assert!(out.status.success());

    let exe = t.path("wrapped.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .arg(&main_object)
            .arg(&wrapper)
            .arg(&archive)
            .arg("-Wl,--wrap=wtarget"),
        "wrapped LTO link",
    );
    assert_eq!(
        run(&exe).status.code(),
        Some(15),
        "the call must reach the wrapper, and the wrapper the original"
    );
}

#[test]
fn lto_keeps_definitions_that_shadow_a_library_export() {
    // An executable definition shadowing a library export is referenced only
    // by the library, so it must be an LTO root and stay exported.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("shadowlib.c");
    std::fs::write(
        &libsrc,
        "int shadowed(void) { return 3; }\n\
         int probe(void) { return shadowed(); }\n",
    )
    .unwrap();
    let so = t.path("libshadow.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-O2", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
    );

    let mainsrc = t.path("shadowmain.c");
    std::fs::write(
        &mainsrc,
        "int shadowed(void) { return 7; }\n\
         extern int probe(void);\n\
         int main(void) { return probe(); }\n",
    )
    .unwrap();
    let exe = t.path("shadowmain.out");
    let dir = t.dir.path().to_str().unwrap();
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-fno-fat-lto-objects", "-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .args(["-L", dir, "-lshadow"]),
        "gcc",
    );

    let text = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    assert!(
        dynsym_defines(&text, "shadowed"),
        "the plugin deleted a definition the executable has to export:\n{text}"
    );
    assert_eq!(
        run_with_library_path(&exe, dir).status.code(),
        Some(7),
        "the library's reference must reach the executable's definition"
    );
}

#[test]
fn dynamic_list_symbols_survive_lto_internalization() {
    // Symbols a dynamic list names must be LTO roots even when nothing in the
    // link references them.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc static not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("ltolist.c");
    std::fs::write(
        &src,
        "int ps_published(void) { return 7; }\n\
         int not_published(void) { return 8; }\n\
         int main(void) { return 0; }\n",
    )
    .unwrap();
    let obj = t.path("ltolist.o");
    output_ok(
        Command::new("gcc")
            .args(["-O2", "-flto", "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj),
        "gcc",
    );
    std::fs::write(t.path("ps.list"), "{ ps_published; };\n").unwrap();
    let exe = t.path("ltolist.out");
    output_ok(
        with_bald("gcc", &t)
            .args(["-O2", "-flto", "-o"])
            .arg(&exe)
            .arg(&obj)
            .arg(format!(
                "-Wl,--dynamic-list={}",
                t.path("ps.list").display()
            )),
        "gcc",
    );
    let text = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    assert!(
        dynsym_defines(&text, "ps_published"),
        "the plugin internalized a listed symbol nothing references:\n{text}"
    );
    assert!(
        !dynsym_defines(&text, "not_published"),
        "an unlisted symbol must not be exported:\n{text}"
    );
    assert_eq!(run(&exe).status.code(), Some(0));
}

#[test]
fn dynamic_list_selectively_exports_from_an_executable() {
    // On an executable the list is a selective --export-dynamic: exactly the
    // named symbols join .dynsym, and --dynamic-list-data names all data.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = t.path("exports.c");
    std::fs::write(
        &src,
        "int listed_fn(void) { return 1; }\n\
         int unlisted_fn(void) { return 2; }\n\
         int listed_data = 3;\n\
         int main(void) { return listed_fn() + unlisted_fn() + listed_data - 6; }\n",
    )
    .unwrap();
    std::fs::write(t.path("exp.txt"), "{ listed_fn; };\n").unwrap();
    let exports = |flag: &str| -> Vec<String> {
        let exe = t.path("exports.out");
        output_ok(
            with_bald("gcc", &t)
                .args(["-O1", "-o"])
                .arg(&exe)
                .arg(&src)
                .arg(format!("-Wl,{flag}")),
            "gcc",
        );
        let mut names: Vec<String> = readelf_stdout(&["--dyn-syms", "-W"], &exe)
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() >= 8
                    && f[6] != "UND"
                    && ["listed_fn", "unlisted_fn", "listed_data"].contains(&f[7]))
                .then(|| f[7].to_string())
            })
            .collect();
        names.sort();
        names
    };

    assert_eq!(
        exports(&format!("--dynamic-list={}", t.path("exp.txt").display())),
        vec!["listed_fn"],
        "a dynamic list exports the symbols it names and no others"
    );
    assert_eq!(
        exports("--export-dynamic-symbol=unlisted_fn"),
        vec!["unlisted_fn"],
        "--export-dynamic-symbol exports from an executable exactly as a list does"
    );
    assert_eq!(
        exports("--dynamic-list-data"),
        vec!["listed_data"],
        "--dynamic-list-data names the data symbols"
    );
}

#[test]
fn canonical_plt_is_published_only_for_address_taken_imports() {
    // A non-zero st_value on an undefined dynsym publishes a canonical PLT:
    // only address-taken imports need one, and the loader must be able to
    // find it through .gnu.hash.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    fn undefined_dynsym_value(exe: &Path, name: &str) -> Option<u64> {
        readelf_stdout(&["--dyn-syms", "-W"], exe)
            .lines()
            .find_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() >= 8 && f[7] == name && f[6] == "UND").then(|| f[1])
            })
            .and_then(|value| u64::from_str_radix(value, 16).ok())
    }

    let t = TestDir::new();
    let libsrc = t.path("provider.c");
    std::fs::write(
        &libsrc,
        "int taken_fn(void) { return 7; }\n\
         int called_fn(void) { return 5; }\n\
         void *addr_of_taken(void) { return (void *)&taken_fn; }\n",
    )
    .unwrap();
    let so = t.path("libcanon.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-O1", "-o"])
            .arg(&so)
            .arg(&libsrc),
        "gcc",
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r"
extern int taken_fn(void);
extern int called_fn(void);
extern void *addr_of_taken(void);
int main(void) {
    void *mine = (void *)&taken_fn;   /* absolute reference: canonical PLT */
    if (called_fn() != 5) return 1;   /* call only: no canonical address */
    return mine == addr_of_taken() ? 42 : 2;
}
",
    )
    .unwrap();
    let exe = t.path("canon.out");
    let dir = t.dir.path().to_str().unwrap();
    output_ok(
        with_bald("gcc", &t)
            .args(["-no-pie", "-fno-pie", "-O1", "-o"])
            .arg(&exe)
            .arg(&mainsrc)
            .args(["-L", dir, "-lcanon"]),
        "gcc",
    );

    assert_eq!(
        undefined_dynsym_value(&exe, "called_fn"),
        Some(0),
        "a called-only import must not be published as a canonical PLT"
    );
    let taken = undefined_dynsym_value(&exe, "taken_fn")
        .expect("taken_fn must remain an undefined dynamic symbol");
    assert_ne!(taken, 0, "an address-taken import needs a canonical PLT");

    assert_eq!(
        run_with_library_path(&exe, dir).status.code(),
        Some(42),
        "the library did not resolve &taken_fn to the executable's canonical PLT"
    );
}

#[test]
fn relocatable_output_over_an_old_file_is_deterministic() {
    if !elf_x86_64_host() {
        return;
    }
    // `-r` into an existing file once left that file's bytes in the padding
    // between sections, so the same link wrote different objects.
    let mut t = TestDir::new();
    let object = t.compile(
        "a.c",
        "char text[3] = \"ab\";\nint f(int x) { return x + 1; }\nlong g = 5;\n",
        &["-O1", "-g"],
    );
    let link = |out: &str| {
        let status = Command::new(env!("CARGO_BIN_EXE_bald"))
            .env("BALD_CACHE", "0")
            .args(["--no-fork", "-r", "-o"])
            .arg(t.path(out))
            .arg(&object)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::read(t.path(out)).unwrap()
    };
    let fresh = link("fresh.o");
    std::fs::write(t.path("reused.o"), vec![0xa5; fresh.len() + 4096]).unwrap();
    assert_eq!(link("reused.o"), fresh);
}

#[test]
fn relocatable_output_compresses_every_debug_section() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // GNU ld and lld compress -r output's debug sections too. Each must
    // decompress to exactly what an uncompressed -r writes, and the object
    // must still link and run.
    let t = TestDir::new();
    let mut source = String::from("#include <stdio.h>\n");
    for i in 0..200 {
        source += &format!("int f{i}(int x) {{ int y = x * {i}; return y + {i}; }}\n");
    }
    source += "int main(void) { printf(\"%d\\n\", f7(1)); return 0; }\n";
    let object = compile_with(&t, "cc", &["-g", "-O1"], "big.c", &source);
    let relocatable = |name: &str, extra: &[&str]| {
        let output = t.path(name);
        output_ok(
            Command::new(bald_test_support_base::bald_executable())
                .args(["-r", "-o"])
                .arg(&output)
                .arg(&object)
                .args(extra),
            "bald -r",
        );
        output
    };
    let raw = relocatable("raw.o", &[]);
    let packed = relocatable("packed.o", &["--compress-debug-sections=zlib"]);
    let headers = readelf_stdout(&["-SW"], &packed);
    for section in [".debug_info", ".debug_abbrev", ".debug_line", ".debug_str"] {
        let line = headers
            .lines()
            .find(|line| line.contains(&format!("] {section} ")))
            .unwrap_or_else(|| panic!("no {section}:\n{headers}"));
        // Flags are the fourth field from the end (Lk, Inf, Al follow).
        let flags = line.split_whitespace().rev().nth(3).unwrap();
        assert!(flags.contains('C'), "{section} is not compressed: {line}");
    }
    let unpacked = t.path("unpacked.o");
    output_ok(
        Command::new("objcopy")
            .arg("--decompress-debug-sections")
            .arg(&packed)
            .arg(&unpacked),
        "objcopy",
    );
    for section in [
        ".debug_info",
        ".debug_line",
        ".debug_str",
        ".rela.debug_info",
    ] {
        assert_eq!(
            debug_hex_dump(&unpacked, section),
            debug_hex_dump(&raw, section),
            "{section}"
        );
    }
    let exe = t.path("big");
    output_ok(with_bald("cc", &t).arg("-o").arg(&exe).arg(&packed), "link");
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "14\n");
}

#[test]
fn relocatable_links_decompress_compressed_debug_inputs() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // `-gz` inputs: relocation offsets are into the decompressed contents,
    // and the output holds those contents uncompressed unless
    // --compress-debug-sections asks, as with GNU ld and lld. The input
    // decompressed by objcopy gives the reference.
    let t = TestDir::new();
    let mut source = String::from("#include <stdio.h>\n");
    for i in 0..50 {
        source += &format!("int f{i}(int x) {{ int y = x * {i}; return y + {i}; }}\n");
    }
    source += "int main(void) { printf(\"%d\\n\", f7(1)); return 0; }\n";
    let packed = compile_with(&t, "cc", &["-g", "-O1", "-gz=zlib"], "gz.c", &source);
    let plain = t.path("plain.o");
    output_ok(
        Command::new("objcopy")
            .arg("--decompress-debug-sections")
            .arg(&packed)
            .arg(&plain),
        "objcopy",
    );
    let relocatable = |input: &Path, name: &str| {
        let output = t.path(name);
        output_ok(
            Command::new(bald_test_support_base::bald_executable())
                .args(["-r", "-o"])
                .arg(&output)
                .arg(input),
            "bald -r",
        );
        output
    };
    let from_packed = relocatable(&packed, "from-gz.o");
    let from_plain = relocatable(&plain, "from-plain.o");
    let headers = readelf_stdout(&["-SW"], &from_packed);
    let line = headers
        .lines()
        .find(|line| line.contains("] .debug_info "))
        .unwrap_or_else(|| panic!("no .debug_info:\n{headers}"));
    assert!(
        !line.split_whitespace().rev().nth(3).unwrap().contains('C'),
        "{line}"
    );
    for section in [".debug_info", ".debug_line", ".rela.debug_info"] {
        assert_eq!(
            debug_hex_dump(&from_packed, section),
            debug_hex_dump(&from_plain, section),
            "{section}"
        );
    }
    let exe = t.path("gz");
    output_ok(
        with_bald("cc", &t).arg("-o").arg(&exe).arg(&from_packed),
        "link",
    );
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "14\n");
}

fn debug_hex_dump(image: &Path, section: &str) -> Vec<String> {
    readelf_stdout(&["-x", section], image)
        .lines()
        .skip(2)
        .map(str::to_owned)
        .collect()
}

/// The binding (for linker-reserved names) and type (for script aliases)
/// of each named symbol in a `-r` output.
fn partial_symbols(t: &TestDir, extra: &[&str], names: &[&str]) -> Vec<String> {
    let symbols = readelf_stdout(&["-sW"], &t.link_ok(&[&["-r"], extra].concat()));
    names
        .iter()
        .map(|name| {
            let line = symbols
                .lines()
                .find(|line| line.split_whitespace().last() == Some(name))
                .unwrap_or_else(|| panic!("no {name}: {symbols}"));
            let fields: Vec<_> = line.split_whitespace().collect();
            format!("{name} {} {}", fields[3], fields[4])
        })
        .collect()
}

#[test]
fn relocatable_output_keeps_weak_references_to_linker_defined_names() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler unavailable");
        return;
    }
    // A later final link defines these; a weak reference must stay weak
    // there (as with ld -r and ld.lld -r), and a strong one strong.
    let mut t = TestDir::new();
    t.compile(
        "refs.s",
        ".weak _DYNAMIC\n.weak __ehdr_start\n.weak _end\n.globl _start\n\
         _start: mov $_DYNAMIC,%rax\nmov $__ehdr_start,%rax\nmov $_end,%rax\n\
         mov $etext,%rax\nret\n",
        &[],
    );
    assert_eq!(
        partial_symbols(&t, &[], &["_DYNAMIC", "__ehdr_start", "_end", "etext"]),
        [
            "_DYNAMIC NOTYPE WEAK",
            "__ehdr_start NOTYPE WEAK",
            "_end NOTYPE WEAK",
            "etext NOTYPE GLOBAL"
        ]
    );
}

#[test]
fn relocatable_script_aliases_keep_their_targets_type() {
    if !elf_x86_64_host() {
        eprintln!("skipping: x86-64 ELF assembler unavailable");
        return;
    }
    // `alias = f;` in a -r script is a function, as ld -r and ld.lld -r say.
    let mut t = TestDir::new();
    t.compile(
        "f.s",
        ".text\n.globl f\n.type f,@function\nf: ret\n.size f,1\n",
        &[],
    );
    let script = t.path("alias.ld");
    std::fs::write(&script, "f_alias = f;\n").unwrap();
    assert_eq!(
        partial_symbols(&t, &["-T", script.to_str().unwrap()], &["f", "f_alias"]),
        ["f FUNC GLOBAL", "f_alias FUNC GLOBAL"]
    );
}
