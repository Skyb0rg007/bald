#![cfg(not(windows))]

//! ELF end-to-end tests: relocatable.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

#[test]
fn gnu_extensions_claim_the_gnu_osabi() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // STB_GNU_UNIQUE and STT_GNU_IFUNC live in the OS-specific ranges, and a
    // reader decodes them only for an object claiming the GNU ABI. Leaving
    // EI_OSABI at SYSV made readelf print `<OS specific>: 10` where GNU ld's
    // output said `UNIQUE`, and report no IFUNC symbols at all. The claim
    // travels from the inputs, the way bfd merges it — so a program using
    // neither extension must NOT be stamped.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    std::fs::write(
        t.path("ifunc.c"),
        "static int real_impl(int x) { return x + 1; }\n\
         static void *resolver(void) { return (void *)real_impl; }\n\
         int fn(int) __attribute__((ifunc(\"resolver\")));\n\
         int main(void) { return fn(41) == 42 ? 0 : 1; }\n",
    )
    .unwrap();
    std::fs::write(t.path("plain.c"), "int main(void) { return 0; }\n").unwrap();
    let build = |src: &str, out: &str| {
        let result = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1", "-o", out, src])
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    build("ifunc.c", "ifunc.out");
    build("plain.c", "plain.out");

    let osabi = |exe: &str| -> String {
        let out = Command::new(readelf())
            .args(["-hW", exe])
            .current_dir(t.path(""))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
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

    // The point of the claim: the symbol becomes decodable.
    let syms = Command::new(readelf())
        .args(["-sW", "ifunc.out"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&syms.stdout).contains("IFUNC"),
        "the ifunc symbol is still undecodable"
    );
    assert_eq!(
        Command::new(t.path("ifunc.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn relocatable_output_keeps_merge_flags() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // SHF_MERGE|SHF_STRINGS and the entsize say "these bytes are records the
    // linker may deduplicate". A partial link that drops them leaves
    // `.rodata.str1.8` looking like plain data, and the final link can never
    // merge what the staged bundle duplicated — 90 bytes of .rodata where
    // GNU ld's partial yielded 53, unrecoverable downstream.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
    let gcc = |args: &[&str]| {
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1"])
            .args(args)
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    gcc(&["-r", "-nostdlib", "-o", "stage.o", "s1.c", "s2.c"]);

    let sections = Command::new(readelf())
        .args(["-SW", "stage.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let sections = String::from_utf8_lossy(&sections.stdout);
    let merge_line = sections
        .lines()
        .find(|l| l.contains(".rodata.str"))
        .unwrap_or_else(|| panic!("no mergeable string section:\n{sections}"));
    assert!(
        merge_line.contains("MS"),
        "the partial link dropped SHF_MERGE|SHF_STRINGS: {merge_line}"
    );

    // The flags are only worth keeping if the next link acts on them: the
    // duplicated literal must collapse to one copy.
    gcc(&["-o", "staged.out", "main.c", "stage.o"]);
    let final_sections = Command::new(readelf())
        .args(["-SW", "staged.out"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let rodata: u64 = String::from_utf8_lossy(&final_sections.stdout)
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some(".rodata"))
        .and_then(|l| u64::from_str_radix(l.split_whitespace().nth(5)?, 16).ok())
        .expect("no .rodata in the final image");
    assert!(
        rodata < 2 * literal.len() as u64,
        ".rodata is {rodata} bytes — both copies of the literal survived"
    );
    assert_eq!(
        Command::new(t.path("staged.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn relocatable_output_keeps_function_section_granularity() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // A -r output is an input to a later link, so every input section name it
    // collapses is granularity that link can never recover. Merging
    // `.text.dead_alpha` into `.text` fused live and dead code into one
    // indivisible blob, and --gc-sections in the final link kept all of it.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1", "-ffunction-sections", "-fdata-sections"])
            .args(args)
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    gcc(&["-r", "-nostdlib", "-o", "stage.o", "lib.c"]);
    let sections = Command::new(readelf())
        .args(["-SW", "stage.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let sections = String::from_utf8_lossy(&sections.stdout);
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
    assert_eq!(
        Command::new(t.path("gc.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn relocatable_output_past_65k_sections_uses_extended_indices() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // e_shnum and st_shndx are 16-bit fields. Past SHN_LORESERVE the count
    // moves into section header 0 and each symbol's index into a parallel
    // .symtab_shndx table. Bald's reader had always understood that encoding;
    // its writer truncated instead, turning 70,013 sections into 4,477 and
    // producing an object whose section names were garbage.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
        .current_dir(t.path(""))
        .output()
        .unwrap();
    assert!(assembled.status.success());

    let staged = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-r", "-nostdlib", "-o", "stage.o", "many.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );

    let headers = Command::new(readelf())
        .args(["-hSW", "stage.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let headers = String::from_utf8_lossy(&headers.stdout);
    // readelf prints `0 (66009)` when e_shnum escaped into section header 0,
    // and `65535 (66007)` when e_shstrndx did — both are the encoding under
    // test, and both are what a truncating writer cannot produce.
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

    // The real test of the encoding is that a linker can read it back: link
    // the staged object into a running program.
    std::fs::write(
        t.path("m.c"),
        "int f0(void);\nint main(void) { f0(); return 0; }\n",
    )
    .unwrap();
    let final_link = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-o", "big.out", "m.c", "stage.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    assert!(
        final_link.status.success(),
        "{}",
        String::from_utf8_lossy(&final_link.stderr)
    );
    assert_eq!(
        Command::new(t.path("big.out"))
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn relocatable_output_keeps_init_priority_section_names() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: host cannot build/run x86-64 Linux ELF");
        return;
    }
    // The number in `.init_array.00101` is the FINAL link's sort key, so a
    // relocatable output must keep it. Collapsing every priority into one
    // `.init_array` (the final-link rule, applied a stage too early) left the
    // entries ordered among themselves and unordered against every other
    // object: a two-stage build ran its constructors in the wrong order,
    // linked cleanly and exited 0. Found by scripts/fuzz-init-order.py.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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

    let gcc = |args: &[&str]| {
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1"])
            .args(args)
            .current_dir(t.path(""))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    gcc(&["-r", "-nostdlib", "-o", "stage.o", "prio.c"]);

    // The priority sections survive the partial link under their own names.
    let sections = Command::new(readelf())
        .args(["-SW", "stage.o"])
        .current_dir(t.path(""))
        .output()
        .unwrap();
    let sections = String::from_utf8_lossy(&sections.stdout);
    assert!(
        sections.contains(".init_array.00101") && sections.contains(".init_array.00500"),
        "the partial link spent the priorities:\n{sections}"
    );

    // And the final link still sorts them against a plain constructor that
    // comes FIRST on the command line: priority wins over link order.
    gcc(&["-o", "prio.out", "main.c", "plain.c", "stage.o"]);
    let out = Command::new(t.path("prio.out")).output().unwrap();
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
    // --no-eh-frame-hdr drops the binary-search index and the
    // PT_GNU_EH_FRAME segment that points at it, keeping .eh_frame itself.
    // The write of the header used to be unconditional: an unplaced section
    // reports offset 0, so the header bytes landed on the ELF magic and the
    // output was not an ELF file at all. Assert the whole shape, not just
    // that the link succeeded.
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let src = t.path("unwind.c");
    std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();

    let build = |name: &str, extra: &[&str]| -> std::path::PathBuf {
        let exe = t.path(name);
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1", "-o"])
            .arg(&exe)
            .arg(&src)
            .args(extra)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    };
    let plain = build("plain.out", &[]);
    let bare = build("bare.out", &["-Wl,--no-eh-frame-hdr"]);

    let headers = |exe: &std::path::Path| -> String {
        let out = Command::new(readelf())
            .args(["-SWlh"])
            .arg(exe)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "readelf rejected the output — not an ELF file?"
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let with = headers(&plain);
    let without = headers(&bare);
    assert!(with.contains(".eh_frame_hdr") && with.contains("GNU_EH_FRAME"));
    assert!(
        !without.contains(".eh_frame_hdr") && !without.contains("GNU_EH_FRAME"),
        "the index survived --no-eh-frame-hdr:\n{without}"
    );
    // .eh_frame itself stays: only the index is suppressed.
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
    assert_eq!(Command::new(&bare).output().unwrap().status.code(), Some(0));
}

#[test]
fn section_start_places_a_section_without_padding_the_file() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --section-start and -Ttext give an output section an explicit address.
    // GNU ld does not pad the file across the gap — it gives the section a
    // LOAD segment of its own, so the offset stays compact while the address
    // jumps, and -Ttext=0x500000 costs kilobytes rather than megabytes. Bald
    // now splits the segment the same way; an earlier attempt that simply
    // advanced the cursor would have written the gap out.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let src = t.path("placed.c");
    std::fs::write(
        &src,
        "__attribute__((section(\".mysec\"))) int placed_var = 42;\n\
         int main(void) { return placed_var == 42 ? 0 : 1; }\n",
    )
    .unwrap();
    let exe = t.path("placed.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-Wl,--section-start=.mysec=0x800000")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sections = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&sections.stdout);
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
    assert_eq!(Command::new(&exe).output().unwrap().status.code(), Some(0));

    // An address behind what the layout already assigned is refused, as GNU
    // ld refuses it, rather than silently overlapping.
    let low = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-o"])
        .arg(t.path("low.out"))
        .arg(&src)
        .arg("-Wl,-Ttext=0x1000")
        .output()
        .unwrap();
    assert!(
        !low.status.success(),
        "an overlapping address must be refused"
    );
}

#[test]
fn spare_dynamic_tags_reserves_room_past_the_terminator() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // GNU ld reserves five spare DT_NULL slots by default so a post-link tool
    // can add tags without moving .dynamic; --spare-dynamic-tags sets how
    // many. Sizing the section for them without writing them made every link
    // fail an internal size check, so the padding is emitted after the
    // terminator and the section grows by exactly 16 bytes per slot.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let src = t.path("spare.c");
    std::fs::write(&src, "int main(void) { return 0; }\n").unwrap();
    let size_with = |spare: u32| -> u64 {
        let exe = t.path("spare.out");
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg(format!("-Wl,--spare-dynamic-tags={spare}"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            Command::new(&exe).output().unwrap().status.code(),
            Some(0),
            "a padded .dynamic must still load"
        );
        let sections = Command::new(readelf())
            .args(["-SW"])
            .arg(&exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&sections.stdout)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --unresolved-symbols was rejected outright. Two of its four modes are
    // not what the names suggest, and both were measured against GNU ld:
    // report-all overrides the allowance a shared library normally has for
    // undefined symbols, and ignore-in-shared-libs does too — it ignores
    // references *from* shared libraries, so an object file's reference is
    // still an error, in an executable and in a library alike.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let src = t.path("undef.c");
    std::fs::write(
        &src,
        "extern int nowhere(void);\nint main(void) { return nowhere(); }\n",
    )
    .unwrap();
    let obj = t.path("undef.o");
    assert!(
        Command::new("gcc")
            .args(["-O1", "-fpic", "-c", "-o"])
            .arg(&obj)
            .arg(&src)
            .output()
            .unwrap()
            .status
            .success()
    );
    let links = |mode: &str, shared: bool| -> bool {
        let out = t.path(if shared { "u.so" } else { "u.out" });
        let mut cmd = Command::new("gcc");
        cmd.arg(format!("-B{}", bdir.display())).args(["-O1"]);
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // The personality routine is reached through a `DW.ref.*` pointer that
    // lives in a section of its own, named by nothing but a CIE. Bald's
    // collector walked .eh_frame records and handled only FDEs, so a CIE's
    // relocations produced no edge, that section was collected, and the CIE
    // that pointed at it survived — the first throw then walked into a dead
    // address and the program died in _Unwind_RaiseException. Four lines of
    // ordinary C++ with -ffunction-sections and --gc-sections reproduce it.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args([
            "-O1",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections",
            "-o",
        ])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let syms = Command::new("nm").arg(&exe).output().unwrap();
    assert!(
        String::from_utf8_lossy(&syms.stdout).contains("DW.ref.__gxx_personality_v0"),
        "the collector took the personality reference the CIE points at"
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "throwing through a collected image must still find its handler"
    );
}

#[test]
fn tlsdesc_relaxes_from_any_register_and_defines_the_module_base() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Two failures on GCC's -mtls-dialect=gnu2 output, both hard link errors
    // on input GNU ld accepts. The descriptor call must reach %rax, but the
    // `lea` that loads it may land in any register with a `mov` to %rax
    // after it, which GCC emits under register pressure — requiring %rax
    // rejected it. And a local-dynamic sequence names `_TLS_MODULE_BASE_`
    // rather than a variable, which nothing defined.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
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
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O1", "-mtls-dialect=gnu2", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-lpthread")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gnu2 TLS descriptors must link:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&exe).output().unwrap().status.code(),
        Some(0),
        "each thread must see its own copy at the right offsets"
    );
}

#[test]
fn driver_run_relocatable_lto_link_survives_pass_through_libraries() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // GCC's `-flto -r` line carries -plugin-opt=-pass-through=-lgcc_s and
    // friends, which exist so the plugin's libraries reach a *final* link.
    // Materializing them in a relocatable link resolves -lgcc_s to a shared
    // object, which -r rejects outright, so every driver-run relocatable LTO
    // link failed while the same link invoked directly succeeded.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let ir = |name: &str, src: &str| -> PathBuf {
        let source = t.path(&format!("{name}.c"));
        std::fs::write(&source, src).unwrap();
        let object = t.path(&format!("{name}.o"));
        let out = Command::new("gcc")
            .args(["-O2", "-flto", "-fno-fat-lto-objects", "-c", "-o"])
            .arg(&object)
            .arg(&source)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        object
    };
    let a = ir("rel_a", "int part_a(void) { return 4; }\n");
    let b = ir(
        "rel_b",
        "int part_a(void);\nint part_b(void) { return part_a() + 3; }\n",
    );
    let partial = t.path("partial.o");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-r", "-o"])
        .arg(&partial)
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "a driver-run relocatable LTO link must not choke on pass-through libraries:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let main = t.path("rel_main.c");
    std::fs::write(
        &main,
        "int part_b(void);\nint main(void) { return part_b() - 7; }\n",
    )
    .unwrap();
    let exe = t.path("rel.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-o"])
        .arg(&exe)
        .arg(&main)
        .arg(&partial)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).output().unwrap().status.code(), Some(0));
}

#[test]
fn wrap_reaches_definitions_the_plugin_owns() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // --wrap renames an undefined reference, and that rename happens after
    // the plugin has been told how every symbol resolves. Two failures follow
    // from taking the pre-rename names as the whole story, and both were
    // found by fuzzing LTO resolution:
    //
    //   * `__wrap_target` and the original behind `__real_target` are
    //     referenced only under names nothing mentions, so an IR definition
    //     of either is internalized and the link fails on a symbol the plugin
    //     deleted, and
    //   * an archive member defining one of them is probed under the wrong
    //     name, so it is never extracted at all.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let ir = |name: &str, src: &str| -> PathBuf {
        let source = t.path(&format!("{name}.c"));
        std::fs::write(&source, src).unwrap();
        let object = t.path(&format!("{name}.o"));
        let out = Command::new("gcc")
            .args(["-O2", "-flto", "-fno-fat-lto-objects", "-c", "-o"])
            .arg(&object)
            .arg(&source)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        object
    };
    // The wrapper is IR, and so is the definition it wraps — which lives in
    // an archive, so it has to be extracted before it can be kept.
    let wrapper = ir(
        "wrapper",
        "int __real_wtarget(void);\nint __wrap_wtarget(void) { return __real_wtarget() + 10; }\n",
    );
    let member = ir("member", "int wtarget(void) { return 5; }\n");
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
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-o"])
        .arg(&exe)
        .arg(&main_object)
        .arg(&wrapper)
        .arg(&archive)
        .arg("-Wl,--wrap=wtarget")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "the wrapped definition never survived the plugin:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&exe).output().unwrap().status.code(),
        Some(15),
        "the call must reach the wrapper, and the wrapper the original"
    );
}

#[test]
fn lto_keeps_definitions_that_shadow_a_library_export() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // An executable definition that shadows a symbol a linked library exports
    // is dynamic on its own, so the library's own reference reaches the
    // executable's copy. Under LTO that definition is also, from the plugin's
    // point of view, an unreferenced function: nothing in the executable calls
    // it. Unless the linker claims it as a root the plugin deletes it, the
    // export goes with it, and the library quietly keeps its own definition.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let libsrc = t.path("shadowlib.c");
    std::fs::write(
        &libsrc,
        "int shadowed(void) { return 3; }\n\
         int probe(void) { return shadowed(); }\n",
    )
    .unwrap();
    let so = t.path("libshadow.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-O2", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("shadowmain.c");
    std::fs::write(
        &mainsrc,
        // main() never calls shadowed(); only the library does, through the
        // dynamic symbol table.
        "int shadowed(void) { return 7; }\n\
         extern int probe(void);\n\
         int main(void) { return probe(); }\n",
    )
    .unwrap();
    let exe = t.path("shadowmain.out");
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-fno-fat-lto-objects", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lshadow"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let syms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&syms.stdout);
    assert!(
        text.lines().any(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            f.len() >= 8 && f[7] == "shadowed" && f[6] != "UND"
        }),
        "the plugin deleted a definition the executable has to export:\n{text}"
    );
    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(7),
        "the library's reference must reach the executable's definition"
    );
}

#[test]
fn dynamic_list_symbols_survive_lto_internalization() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A dynamic list names symbols nothing in the link calls — GDB publishes
    // its libthread_db entry points exactly this way. Under LTO the plugin
    // dead-strips or internalizes any prevailing definition the linker does
    // not claim as a root, so the list has to be part of that claim. It was
    // not, and GDB linked by Bald exported none of its nine ps_* symbols
    // while running perfectly well otherwise.
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let src = t.path("ltolist.c");
    std::fs::write(
        &src,
        "int ps_published(void) { return 7; }\n\
         int not_published(void) { return 8; }\n\
         int main(void) { return 0; }\n",
    )
    .unwrap();
    let obj = t.path("ltolist.o");
    let out = Command::new("gcc")
        .args(["-O2", "-flto", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(t.path("ps.list"), "{ ps_published; };\n").unwrap();
    let exe = t.path("ltolist.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-O2", "-flto", "-o"])
        .arg(&exe)
        .arg(&obj)
        .arg(format!(
            "-Wl,--dynamic-list={}",
            t.path("ps.list").display()
        ))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let syms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&syms.stdout);
    let defined = |name: &str| {
        text.lines().any(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            f.len() >= 8 && f[7] == name && f[6] != "UND"
        })
    };
    assert!(
        defined("ps_published"),
        "the plugin internalized a listed symbol nothing references:\n{text}"
    );
    assert!(
        !defined("not_published"),
        "an unlisted symbol must not be exported:\n{text}"
    );
    assert_eq!(Command::new(&exe).output().unwrap().status.code(), Some(0));
}

#[test]
fn dynamic_list_selectively_exports_from_an_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // On an executable the list is a selective --export-dynamic: exactly the
    // named symbols join .dynsym, and --dynamic-list-data names all data.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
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
    let bdir = bald_as_ld(&t);
    let exports = |flag: &str| -> Vec<String> {
        let exe = t.path("exports.out");
        let out = Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-O1", "-o"])
            .arg(&exe)
            .arg(&src)
            .arg(format!("-Wl,{flag}"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let syms = Command::new(readelf())
            .args(["--dyn-syms", "-W"])
            .arg(&exe)
            .output()
            .unwrap();
        let mut names: Vec<String> = String::from_utf8_lossy(&syms.stdout)
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                (f.len() >= 8
                    && f[6] != "UND"
                    && (f[7] == "listed_fn" || f[7] == "unlisted_fn" || f[7] == "listed_data"))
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // To the loader, an undefined symbol carrying a non-zero st_value is a
    // definition — the canonical-PLT protocol. Two failures hide behind that
    // one field, and semantic dynamic fuzzing found both:
    //
    //   * publishing it for a plain call (an import whose address nobody
    //     takes) hands every other object in the process this executable's
    //     stub as the symbol's address, and
    //   * publishing it outside the hashed region of .gnu.hash leaves an
    //     address the loader cannot look up, so the library silently keeps
    //     its own definition and pointer equality breaks.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    fn undefined_dynsym_value(exe: &Path, name: &str) -> Option<u64> {
        let out = Command::new(readelf())
            .args(["--dyn-syms", "-W"])
            .arg(exe)
            .output()
            .unwrap();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 8 && f[7] == name && f[6] == "UND" {
                return u64::from_str_radix(f[1], 16).ok();
            }
        }
        None
    }

    let t = TestDir::new();
    let libsrc = t.path("provider.c");
    std::fs::write(
        &libsrc,
        // addr_of_taken() is the library reading its own reference: default
        // visibility, so it must resolve to whatever the process agrees is
        // the address of taken_fn.
        "int taken_fn(void) { return 7; }\n\
         int called_fn(void) { return 5; }\n\
         void *addr_of_taken(void) { return (void *)&taken_fn; }\n",
    )
    .unwrap();
    let so = t.path("libcanon.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-O1", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        r#"
extern int taken_fn(void);
extern int called_fn(void);
extern void *addr_of_taken(void);
int main(void) {
    void *mine = (void *)&taken_fn;   /* absolute reference: canonical PLT */
    if (called_fn() != 5) return 1;   /* call only: no canonical address */
    return mine == addr_of_taken() ? 42 : 2;
}
"#,
    )
    .unwrap();
    let exe = t.path("canon.out");
    let bdir = bald_as_ld(&t);
    let dir = t.dir.path().to_str().unwrap().to_string();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-fno-pie", "-O1", "-o"])
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lcanon"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(
        undefined_dynsym_value(&exe, "called_fn"),
        Some(0),
        "a called-only import must not be published as a canonical PLT"
    );
    let taken = undefined_dynsym_value(&exe, "taken_fn")
        .expect("taken_fn must remain an undefined dynamic symbol");
    assert_ne!(taken, 0, "an address-taken import needs a canonical PLT");

    let res = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(
        res.status.code(),
        Some(42),
        "the library did not resolve &taken_fn to the executable's canonical PLT"
    );
}
