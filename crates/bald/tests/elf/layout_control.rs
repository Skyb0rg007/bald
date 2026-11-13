#![cfg(not(windows))]

//! ELF end-to-end tests: layout controls on the command line — Mold's
//! `--section-order`, `--section-align`, `--physical-image-base`, `--filler`,
//! `-z keep-text-section-prefix` and `-z separate-*`, and GNU ld's
//! `-Trodata-segment`/`-Tldata-segment`.
//!
//! The expected layouts are the ones Mold 2.42 (and GNU ld, for its options)
//! produce for the same inputs and options.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, run};
use bald_test_support_base::elf_libc::link_via_gcc;
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr};
use bald_test_support_elf::elf_harness::{driver, plain_with, write_file, x86_64_host};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const PAGE: u64 = 0x1000;

#[derive(Debug)]
struct Load {
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    flags: String,
}

#[derive(Debug)]
struct Section {
    name: String,
    addr: u64,
    offset: u64,
    size: u64,
    align: u64,
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn loads(exe: &Path) -> Vec<Load> {
    readelf_stdout(&["-l", "-W"], exe)
        .lines()
        .map(str::split_whitespace)
        .filter_map(|mut f| {
            (f.next()? == "LOAD").then(|| {
                let f: Vec<&str> = f.collect();
                Load {
                    offset: hex(f[0]),
                    vaddr: hex(f[1]),
                    paddr: hex(f[2]),
                    filesz: hex(f[3]),
                    memsz: hex(f[4]),
                    flags: f[5..f.len() - 1].join(""),
                }
            })
        })
        .collect()
}

fn sections(exe: &Path) -> Vec<Section> {
    readelf_stdout(&["-S", "-W"], exe)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            if rest.starts_with("Nr]") {
                return None;
            }
            let f: Vec<&str> = rest.split_once(']')?.1.split_whitespace().collect();
            (f.len() >= 7).then(|| Section {
                name: f[0].to_string(),
                addr: hex(f[2]),
                offset: hex(f[3]),
                size: hex(f[4]),
                align: f[f.len() - 1].parse().unwrap(),
            })
        })
        .collect()
}

fn section(exe: &Path, name: &str) -> Section {
    sections(exe).into_iter().find(|s| s.name == name).unwrap_or_else(|| panic!("no {name} in {}", exe.display()))
}

/// Link a C program through the gcc driver with bald as `ld`, returning the
/// driver's result rather than insisting on success.
fn gcc_link(t: &TestDir, src_name: &str, source: &str, flags: &[&str]) -> (PathBuf, Output) {
    let src = write_file(t, src_name, source);
    let exe = t.path("out");
    let out = driver(t, "gcc").args(flags).arg("-o").arg(&exe).arg(&src).output().unwrap();
    (exe, out)
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A freestanding program whose exit status (34) reads .text, .rodata,
/// .data and .bss, so a misplaced section shows as a crash or a wrong status.
const BARE: &str = "const int table[4] = {1, 2, 3, 4};\n\
     int idx = 3;\n\
     int counter = 30;\n\
     int zero[16];\n\
     void _start(void) {\n\
       long status = counter + table[idx] + zero[2];\n\
       __asm__ volatile(\"syscall\" : : \"a\"(60), \"D\"(status) : \"rcx\", \"r11\", \"memory\");\n\
       __builtin_unreachable();\n\
     }\n";

fn bare(t: &mut TestDir) {
    t.compile("bare.c", BARE, &plain_with(&["-O1"]));
}

const HELLO: &str = "#include <stdio.h>\n\
     int data_var = 42;\n\
     int bss_var;\n\
     const char *msg = \"hi\";\n\
     __attribute__((section(\".text.hot.foo\"))) int hot(void) { return 1; }\n\
     __attribute__((section(\".text.unlikely.bar\"))) int cold(void) { return 2; }\n\
     int main(void) { printf(\"%s %d %d %d\\n\", msg, data_var, bss_var, hot() + cold()); return 0; }\n";

fn runs_hello(exe: &Path) {
    let out = run(exe);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "hi 42 0 3\n");
}

#[test]
fn section_order_lays_out_groups_addresses_and_symbols() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    bare(&mut t);
    // No EHDR/PHDR: the headers sit unmapped at the start of the file, and
    // the text starts on the next page of it, congruent to 0x10000000.
    let exe = t.link_ok(&["--section-order==0x10000000 TEXT %4096 RODATA !marker DATA BSS"]);
    assert_eq!(run(&exe).status.code(), Some(34));
    let l = loads(&exe);
    let shape: Vec<(u64, u64, &str)> = l.iter().map(|l| (l.offset, l.vaddr, l.flags.as_str())).collect();
    assert_eq!(shape, [(0x1000, 0x1000_0000, "RE"), (0x2000, 0x1000_1000, "R"), (0x3000, 0x1000_2000, "RW"),], "{l:?}");
    assert!(!readelf_stdout(&["-l", "-W"], &exe).contains("PHDR"));
    // `!marker` is the address after the last read-only section.
    let rodata_end = sections(&exe)
        .iter()
        .filter(|s| s.addr >= 0x1000_1000 && s.addr < 0x1000_2000)
        .map(|s| s.addr + s.size)
        .max()
        .unwrap();
    assert_eq!(sym_addr(&exe, "marker"), rodata_end);

    // Under `-z separate-code` only the text is page-separated, and the data
    // follows the read-only data without a gap, in memory as in the file,
    // as Mold lays it out. (`-z noseparate-code` would pack the text in with
    // them too, and then the data's mapping takes the text's page — Mold's
    // output crashes the same way.)
    let exe = t.link_ok(&["-z", "separate-code", "--section-order==0x10000000 TEXT RODATA !marker DATA BSS"]);
    assert_eq!(run(&exe).status.code(), Some(34));
    let l = loads(&exe);
    assert_eq!((l[1].vaddr, l[1].offset), (0x1000_1000, 0x2000), "{l:?}");
    let data = section(&exe, ".data");
    assert!(data.addr - sym_addr(&exe, "marker") < 8, "{l:?}");
    assert_eq!(data.offset - l[1].offset, data.addr - l[1].vaddr);
}

#[test]
fn section_order_maps_headers_and_moves_the_address() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = "#include <stdio.h>\n\
         extern char text_start[], image_end[];\n\
         int counter = 3;\n\
         int zeroed[64];\n\
         int main(void) {\n\
           printf(\"%d %p %p\\n\", counter + zeroed[5], (void *)text_start, (void *)image_end);\n\
           return 0;\n\
         }\n";
    let (exe, out) = gcc_link(
        &t,
        "ordered.c",
        src,
        &[
            "-no-pie",
            "-Wl,--section-order==0x300000 EHDR PHDR %0x10000 !text_start TEXT =0x500000 RODATA DATA BSS !image_end",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let bss = section(&exe, ".bss");
    let expected = format!("3 0x310000 {:#x}\n", bss.addr + bss.size);
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), expected);
    let l = loads(&exe);
    assert_eq!((l[0].offset, l[0].vaddr, l[0].flags.as_str()), (0, 0x30_0000, "R"));
    assert_eq!((l[1].vaddr, l[1].flags.as_str()), (0x31_0000, "RE"));
    assert_eq!((l[2].vaddr, l[2].flags.as_str()), (0x50_0000, "R"));
    let phdrs = readelf_stdout(&["-l", "-W"], &exe);
    let phdr = phdrs.lines().find(|l| l.contains("PHDR")).unwrap();
    assert!(phdr.contains("0x0000000000300040"), "{phdr}");
}

#[test]
fn section_order_refuses_what_it_cannot_lay_out() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    bare(&mut t);
    for (args, message) in [
        (&["--section-order=TEXT DATA"][..], "missing section specification for"),
        (&["--section-order=TEXT EHDR"], "EHDR must be the first"),
        (&["--section-order=EHDR TEXT RODATA DATA BSS"], "PHDR must come right after EHDR"),
        (&["--section-order==0x2000000 TEXT =0x1000000 RODATA DATA BSS"], "address goes backward"),
        (&["--section-order==0x1234 EHDR PHDR TEXT RODATA DATA BSS"], "page-aligned"),
        (
            &["--section-order=TEXT RODATA DATA BSS", "--section-start=.data=0x800000"],
            "--section-start may not be used with --section-order",
        ),
        (
            &["--section-order=TEXT RODATA DATA BSS", "-Trodata-segment=0x800000"],
            "-Trodata-segment and -Tldata-segment place segments of the built-in layout",
        ),
    ] {
        let (_, out) = t.link(args);
        assert!(!out.status.success(), "{args:?} linked");
        assert!(stderr(&out).contains(message), "{args:?}: {}", stderr(&out));
    }
    // The loader reads a dynamic image's program headers from memory.
    let (_, out) =
        gcc_link(&t, "dyn.c", "int main(void) { return 0; }\n", &["-Wl,--section-order=TEXT RODATA DATA BSS"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("must list EHDR and PHDR"), "{}", stderr(&out));
}

#[test]
fn section_align_sets_output_section_alignment() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    bare(&mut t);
    let exe = t.link_ok(&["--section-align=.data=0x100", "--section-align", ".bss=64", "--section-align=.text=8"]);
    assert_eq!(run(&exe).status.code(), Some(34));
    for (name, align) in [(".data", 0x100), (".bss", 64), (".text", 8)] {
        let s = section(&exe, name);
        assert_eq!(s.align, align, "{s:?}");
        assert_eq!(s.addr % align, 0, "{s:?}");
    }
}

/// GNU ld (and lld and Mold, where they take these options) read a section
/// or segment address as hexadecimal with or without its 0x prefix, so the
/// `ld -Ttext 7c00` of a boot sector places .text at 0x7c00, not 7c00 decimal.
/// GNU ld 2.44's ELF `--image-base` is `-Ttext-segment` under another name
/// (`--image-base=16777216` is 0x16777216, `+0x1000000` is accepted); lld's
/// stays decimal unless prefixed.
#[test]
fn section_and_segment_addresses_are_hexadecimal() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    bare(&mut t);
    for (args, name, addr) in [
        // Above mmap_min_addr, so the program still runs.
        (&["-Ttext", "7c0000"][..], ".text", 0x7c_0000),
        (&["-Ttext=1000000"], ".text", 0x100_0000),
        (&["-Tdata=0x20000000", "-Ttext=100000"], ".text", 0x10_0000),
        (&["-Tdata", "20000000"], ".data", 0x2000_0000),
        (&["-Tbss=30000000"], ".bss", 0x3000_0000),
        (&["--section-start=.data=200000"], ".data", 0x20_0000),
        (&["--section-start", ".data=0X300000"], ".data", 0x30_0000),
        // GNU ld 2.44 reads these with strtoul, so a leading sign is part of
        // the number: `-Ttext=+1000` places .text at 0x1000 and `-Ttext=-1`
        // at 0xffffffffffffffff. LLD 23 rejects both ("invalid argument").
        (&["-Ttext=+1000000"], ".text", 0x100_0000),
        (&["--section-start=.data=+200000"], ".data", 0x20_0000),
    ] {
        let exe = t.link_ok(args);
        assert_eq!(run(&exe).status.code(), Some(34), "{args:?}");
        assert_eq!(section(&exe, name).addr, addr, "{args:?}");
    }
    for args in [&["-Ttext-segment=10000000"][..], &["-Ttext-segment", "10000000"]] {
        let exe = t.link_ok(args);
        assert_eq!(run(&exe).status.code(), Some(34), "{args:?}");
        assert_eq!(loads(&exe)[0].vaddr, 0x1000_0000, "{args:?}");
    }
    for args in [&["--image-base=1000000"][..], &["--image-base", "+0x1000000"]] {
        let exe = t.link_ok(args);
        assert_eq!(run(&exe).status.code(), Some(34), "{args:?}");
        assert_eq!(loads(&exe)[0].vaddr, 0x100_0000, "{args:?}");
    }
    let lld = t.path("lld-image-base");
    let out = Command::new(bald_executable())
        .args(["-flavor", "gnu", "--image-base=16777216", "-o"])
        .arg(&lld)
        .arg(t.path("bare.o"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(loads(&lld)[0].vaddr, 0x100_0000);
    // GNU ld 2.44: "invalid hex number `0x'" (likewise `1g', `0x+1', `+').
    for bad in ["-Ttext=0x", "-Ttext=1g", "-Ttext=0x+1", "-Ttext=+"] {
        assert!(!t.link(&[bad]).1.status.success(), "{bad}");
    }
    for bad in ["-Ttext=+1000", "-Ttext=-1", "-Ttext=0x", "-Ttext=1g"] {
        let out = Command::new(bald_executable())
            .args(["-flavor", "gnu", "-o"])
            .arg(t.path("lld-out"))
            .arg(bad)
            .arg(t.path("bare.o"))
            .output()
            .unwrap();
        assert!(!out.status.success(), "ld.lld {bad}");
    }
}

#[test]
fn physical_image_base_numbers_the_load_image() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // Exits 0 when `__phys_start_mysec` is in the load image at 0x08xxxxxx
    // and `__start_mysec` where the section runs, at 0x40000000.
    t.compile(
        "phys.c",
        "extern char __phys_start_mysec[], __phys_stop_mysec[], __start_mysec[], __stop_mysec[];\n\
         __attribute__((section(\"mysec\"), used)) int payload[4] = {1, 2, 3, 4};\n\
         void _start(void) {\n\
           long ok = (__stop_mysec - __start_mysec == 16) &&\n\
                     (__phys_stop_mysec - __phys_start_mysec == 16) &&\n\
                     ((unsigned long)__phys_start_mysec >> 24 == 0x08) &&\n\
                     ((unsigned long)__start_mysec >> 24 == 0x40);\n\
           __asm__ volatile(\"syscall\" : : \"a\"(60), \"D\"(!ok) : \"rcx\", \"r11\", \"memory\");\n\
           __builtin_unreachable();\n\
         }\n",
        &plain_with(&["-O1"]),
    );
    let exe = t.link_ok(&[
        "--physical-image-base=0x8000000",
        "--section-order==0x20000000 EHDR PHDR TEXT RODATA =0x40000000 DATA BSS",
    ]);
    assert_eq!(run(&exe).status.code(), Some(0));
    // The image runs far from 0x8000000, so every segment is packed there,
    // one after another.
    let l = loads(&exe);
    assert_eq!(l[0].paddr, 0x800_0000);
    for pair in l.windows(2) {
        assert_eq!(pair[1].paddr, pair[0].paddr + pair[0].memsz, "{l:?}");
    }
    // Where the image does run at its physical base, every segment stays
    // in place (p_paddr == p_vaddr) for as long as the gaps are small.
    t.objects.clear();
    bare(&mut t);
    let exe = t.link_ok(&["-Ttext-segment=0x10000000", "--physical-image-base=0x10000000"]);
    assert_eq!(run(&exe).status.code(), Some(34));
    assert!(loads(&exe).iter().all(|l| l.paddr == l.vaddr));
}

/// GNU ld writes a PIE whose lowest PT_LOAD is not at 0 (`-pie
/// -Ttext-segment=0x400000`) as ET_EXEC: it cannot be loaded anywhere else.
#[test]
fn pie_at_a_fixed_text_segment_is_an_executable() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("exit.s", ".globl _start\n_start: mov $60, %eax\n mov $34, %edi\n syscall\n", &[]);
    let e_type = |exe: &Path| {
        let bytes = std::fs::read(exe).unwrap();
        u16::from_le_bytes([bytes[16], bytes[17]])
    };
    assert_eq!(e_type(&t.link_ok(&["-pie"])), 3);
    let exe = t.link_ok(&["-pie", "-Ttext-segment=0x400000"]);
    assert_eq!(e_type(&exe), 2);
    assert_eq!(run(&exe).status.code(), Some(34));
}

#[test]
fn filler_fills_the_gaps_between_sections() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    bare(&mut t);
    // The gap after the text segment's last section, up to the next page.
    let gap = |exe: &Path| {
        let bytes = std::fs::read(exe).unwrap();
        let text = section(exe, ".text");
        let end = (text.offset + text.size) as usize;
        bytes[end..(end + 1).next_multiple_of(PAGE as usize)].to_vec()
    };
    let plain = t.link_ok(&[]);
    assert!(gap(&plain).iter().all(|&b| b == 0));
    let filled = t.link_ok(&["--filler=0xcc"]);
    assert_eq!(run(&filled).status.code(), Some(34));
    let bytes = gap(&filled);
    assert!(!bytes.is_empty() && bytes.iter().all(|&b| b == 0xcc), "{bytes:x?}");
    // Section contents are what they were.
    let text = section(&filled, ".text");
    let range = text.offset as usize..(text.offset + text.size) as usize;
    assert_eq!(std::fs::read(&plain).unwrap()[range.clone()], std::fs::read(&filled).unwrap()[range]);
}

#[test]
fn keep_text_section_prefix_keeps_hot_and_cold_code_apart() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let names = |exe: &Path| -> Vec<String> {
        sections(exe).into_iter().map(|s| s.name).filter(|n| n.starts_with(".text")).collect()
    };
    let exe = link_via_gcc(&t, "hot.c", HELLO, &["-Wl,-z,keep-text-section-prefix"]);
    runs_hello(&exe);
    assert_eq!(names(&exe), [".text", ".text.hot", ".text.unlikely"]);
    // LLVM's machine function splitter's `.text.split.` stays apart too, as
    // in lld.
    let split = format!("{HELLO}__attribute__((used, section(\".text.split.s\"))) int split(void) {{ return 3; }}\n");
    let exe = link_via_gcc(&t, "split.c", &split, &["-Wl,-z,keep-text-section-prefix"]);
    runs_hello(&exe);
    assert_eq!(
        names(&exe),
        // Equal-rank orphans retain their first input occurrence.
        [".text", ".text.hot", ".text.unlikely", ".text.split"]
    );
    let exe = link_via_gcc(&t, "hot.c", HELLO, &["-Wl,-z,keep-text-section-prefix,-z,nokeep-text-section-prefix"]);
    runs_hello(&exe);
    assert_eq!(names(&exe), [".text"]);
    // Enough sections for the parallel binner, which names them apart from
    // the serial one.
    let many: String = (0..9000)
        .map(|i| format!("__attribute__((used, section(\".text.hot.h{i}\"))) int h{i}(void) {{ return {i}; }}\n"))
        .collect();
    let exe = link_via_gcc(&t, "many.c", &format!("{HELLO}{many}"), &["-Wl,-z,keep-text-section-prefix"]);
    runs_hello(&exe);
    assert_eq!(names(&exe), [".text", ".text.hot", ".text.unlikely"]);
}

#[test]
fn separate_code_options_decide_the_padding_between_segments() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let link = |flag: Option<&str>| {
        let flags: Vec<String> = flag.map(|f| format!("-Wl,-z,{f}")).into_iter().collect();
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        let exe = link_via_gcc(&t, "sep.c", HELLO, &flags);
        runs_hello(&exe);
        let l = loads(&exe);
        for load in &l {
            assert_eq!(load.offset % PAGE, load.vaddr % PAGE, "{load:?}");
        }
        // Whatever the file does, no two segments share a page in memory.
        for pair in l.windows(2) {
            assert!(pair[1].vaddr / PAGE > (pair[0].vaddr + pair[0].memsz - 1) / PAGE, "{l:?}");
        }
        l
    };
    // bald's default is -z separate-loadable-segments.
    for flag in [None, Some("separate-loadable-segments")] {
        assert!(link(flag).iter().all(|l| l.offset % PAGE == 0), "{flag:?}");
    }
    // Only the executable segment is padded in the file.
    let l = link(Some("separate-code"));
    let text = l.iter().position(|l| l.flags.contains('E')).unwrap();
    assert_eq!(l[text].offset % PAGE, 0, "{l:?}");
    assert_eq!(l[text + 1].offset % PAGE, 0, "{l:?}");
    assert!(l.iter().any(|l| l.offset % PAGE != 0), "{l:?}");
    // Nothing is: each segment starts in the file where the last one ended.
    let l = link(Some("noseparate-code"));
    for pair in l.windows(2) {
        assert!(pair[1].offset - (pair[0].offset + pair[0].filesz) < 0x40, "{l:?}");
    }
}

#[test]
fn rodata_and_ldata_segments_go_where_asked() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    for spelling in [
        "-Wl,-Trodata-segment=0x800000",
        "-Wl,-Trodata-segment,0x800000",
        // GNU ld reads the address as hexadecimal, 0x or not.
        "-Wl,-Trodata-segment=800000",
    ] {
        let exe = link_via_gcc(&t, "ro.c", HELLO, &["-no-pie", spelling]);
        runs_hello(&exe);
        let l = loads(&exe);
        let text = l.iter().position(|l| l.flags == "RE").unwrap();
        assert_eq!((l[text + 1].vaddr, l[text + 1].flags.as_str()), (0x80_0000, "R"));
        assert!(l[text + 2].vaddr > 0x80_0000);
    }
    // -mcmodel=medium puts big objects in .lrodata/.ldata/.lbss, which
    // -Tldata-segment moves, as GNU ld does, leaving .lbss behind .bss.
    let large = "#include <stdio.h>\n\
         int big_data[100000] = {1, 2, 3};\n\
         int big_bss[100000];\n\
         const int big_ro[100000] = {7};\n\
         int small = 5;\n\
         int main(void) {\n\
           big_bss[5] = big_data[1] + big_ro[0];\n\
           printf(\"%d %d\\n\", big_bss[5], small);\n\
           return 0;\n\
         }\n";
    let exe = link_via_gcc(&t, "large.c", large, &["-no-pie", "-mcmodel=medium", "-Wl,-Tldata-segment=10000000"]);
    assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "9 5\n");
    let lrodata = section(&exe, ".lrodata");
    let ldata = section(&exe, ".ldata");
    let bss = section(&exe, ".bss");
    let lbss = section(&exe, ".lbss");
    assert_eq!(lrodata.addr, 0x1000_0000);
    assert!(ldata.addr > lrodata.addr);
    assert!(bss.addr < lbss.addr && lbss.addr < lrodata.addr);

    // Without it, the large data stays out of the 2 GiB window the
    // small-model code, .rodata, .data and .bss share, as in lld:
    // .lrodata ahead of the text, .ldata and .lbss after .bss (.ldata
    // in a LOAD of its own, after the zero-filled tail).
    for pie in ["-pie", "-no-pie"] {
        let exe = link_via_gcc(&t, "large.c", large, &[pie, "-mcmodel=medium"]);
        assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "9 5\n");
        let [lrodata, text, rodata, data, bss, ldata, lbss] =
            [".lrodata", ".text", ".rodata", ".data", ".bss", ".ldata", ".lbss"].map(|name| section(&exe, name));
        assert!(lrodata.addr + lrodata.size <= text.addr, "{pie}");
        assert!(text.addr < rodata.addr && rodata.addr < data.addr, "{pie}");
        assert!(data.addr < bss.addr && bss.addr + bss.size <= ldata.addr, "{pie}");
        assert!(ldata.addr + ldata.size <= lbss.addr, "{pie}");
        let l = loads(&exe);
        assert!(l.iter().any(|l| l.vaddr == ldata.addr && l.flags == "RW"), "{pie}: {l:#x?}");
    }
}

/// gcc -fPIC -mcmodel=medium reaches big arrays in .lbss through the GOT;
/// past 2 GiB of them a relaxed `lea` cannot, and the load stays a GOT load
/// (as in GNU ld and lld). The arrays are NOBITS: nothing big hits the disk.
#[test]
fn medium_model_got_loads_past_2_gib_keep_their_slots() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = "#include <stdio.h>\n\
         char big1[2500u << 20], big2[2500u << 20];\n\
         int main(void) {\n\
           big1[1] = 1; big2[(2500u << 20) - 1] = 2;\n\
           printf(\"%d %d\\n\", big1[1], big2[(2500u << 20) - 1]);\n\
           return 0;\n\
         }\n";
    for pie in ["-pie", "-no-pie"] {
        let exe = link_via_gcc(&t, "two.c", source, &["-O1", "-fPIC", "-mcmodel=medium", pie]);
        assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "1 2\n", "{pie}");
    }
}

fn assert_loads_apart(exe: &Path) -> Vec<Load> {
    let l = loads(exe);
    for pair in l.windows(2) {
        assert!(
            (pair[0].vaddr + pair[0].memsz).next_multiple_of(PAGE) <= pair[1].vaddr & !(PAGE - 1),
            "LOADs out of order or on one page in {}: {l:#x?}",
            exe.display()
        );
    }
    l
}

/// GNU refuses its overlapping default-script runtime prefix here. Bald
/// instead follows its documented header-below-text policy and LLD's safe
/// acceptance. A static image with actual metadata overlap remains refused.
#[test]
fn text_at_the_image_base_keeps_runtime_mappings_safe() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let check_mapping = |image: &Path| {
        let output = run(image);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "hi 42 0 3\n");
        let l = assert_loads_apart(image);
        for load in &l {
            assert_eq!(load.offset % PAGE, load.vaddr % PAGE, "{load:x?}");
            assert!(load.filesz <= load.memsz, "{load:x?}");
        }
        let bytes = std::fs::read(image).unwrap();
        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as u64;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as u64;
        assert_eq!(l[0].offset, 0, "{l:x?}");
        assert!(l[0].filesz >= phoff + phentsize * phnum, "headers not mapped: {l:x?}");
        assert!(l[0].vaddr < 0x40_0000, "headers not below text: {l:x?}");
        assert_eq!(section(image, ".text").addr, 0x40_0000);
        for name in [
            ".note.gnu.build-id",
            ".interp",
            ".dynsym",
            ".dynstr",
            ".init",
            ".plt",
            ".text",
            ".fini",
            ".rodata",
            ".eh_frame",
            ".init_array",
            ".fini_array",
            ".dynamic",
            ".got",
            ".data",
            ".bss",
        ] {
            let sec = section(image, name);
            let load = l
                .iter()
                .find(|load| load.vaddr <= sec.addr && sec.addr + sec.size <= load.vaddr + load.memsz)
                .unwrap_or_else(|| panic!("{name} not mapped: {sec:x?} {l:x?}"));
            if name != ".bss" {
                assert_eq!(sec.offset - load.offset, sec.addr - load.vaddr, "{name}: {sec:x?} {load:x?}");
                assert!(sec.offset + sec.size <= load.offset + load.filesz, "{name}: {sec:x?} {load:x?}");
            }
        }
    };
    for flags in [&["-no-pie"][..], &["-static"]] {
        let options = [flags, &["-Wl,-Ttext=0x400000", "-Wl,--build-id"]].concat();
        let (exe, out) = gcc_link(&t, "ttext.c", HELLO, &options);
        if flags.contains(&"-static") {
            assert!(!out.status.success(), "{}", stderr(&out));
            assert!(stderr(&out).contains("section .text overlaps the metadata preceding it"), "{}", stderr(&out));
        } else {
            assert!(out.status.success(), "{}", stderr(&out));
            check_mapping(&exe);
            assert_eq!(loads(&exe)[0].vaddr, 0x3f_f000);
            let lld = t.path("lld");
            let reference = Command::new("gcc")
                .args(bald_test_support_lld::fuse_ld_lld())
                .arg(t.path("ttext.c"))
                .args(&options)
                .arg("-o")
                .arg(&lld)
                .output()
                .unwrap();
            assert!(reference.status.success(), "{}", stderr(&reference));
            check_mapping(&lld);
        }
        let reference = Command::new("gcc")
            .arg("-fuse-ld=bfd")
            .arg(t.path("ttext.c"))
            .args(&options)
            .arg("-o")
            .arg(t.path("reference"))
            .output()
            .unwrap();
        assert!(!reference.status.success(), "GNU ld accepted overlapping runtime sections");
    }
}

/// An orphan placed by `--section-start` below the image gets a LOAD of its
/// own, sorted first and carrying the headers, as in GNU ld; the rest of the
/// image stays where it would be without it. Sharing the headers' file page
/// is valid when the mappings agree; overlapping code mappings are refused.
#[test]
fn an_orphan_placed_below_the_image_loads_first() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let src = "#include <stdio.h>\n\
         __attribute__((section(\".farcode\"), noinline)) int far_fn(int x) { return x + 5; }\n\
         int data_var = 37;\n\
         int main(void) { printf(\"%d\\n\", far_fn(data_var)); return 0; }\n";
    let plain = link_via_gcc(&t, "plain.c", src, &["-no-pie"]);
    for flags in [&["-no-pie"][..], &["-static"]] {
        for start in ["0x200000", "0x30000000"] {
            let exe = link_via_gcc(
                &t,
                "orphan.c",
                src,
                &[flags, &[&format!("-Wl,--section-start=.farcode={start}")[..]]].concat(),
            );
            assert_eq!(String::from_utf8_lossy(&run(&exe).stdout), "42\n");
            let l = assert_loads_apart(&exe);
            let far = section(&exe, ".farcode");
            assert_eq!(far.addr, hex(start));
            if flags == ["-no-pie"] {
                assert_eq!(section(&exe, ".data").addr, section(&plain, ".data").addr);
            }
            if far.addr < 0x40_0000 {
                // The headers lead the lowest LOAD, below the orphan.
                assert_eq!(l[0].offset, 0, "{l:#x?}");
                assert!(l[0].vaddr < far.addr);
                assert!(l.iter().any(|load| load.vaddr <= far.addr && far.addr < load.vaddr + load.memsz));
            }
        }
    }
    let (shared_page, out) = gcc_link(&t, "shared-page.c", src, &["-no-pie", "-Wl,--section-start=.farcode=0x400800"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&run(&shared_page).stdout), "42\n");
    let (_, out) = gcc_link(&t, "clash.c", src, &["-no-pie", "-Wl,--section-start=.farcode=0x401040"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("share a 0x1000-byte page"), "{}", stderr(&out));
}

/// A named section placed below the image base (`-Ttext`, `-Tdata`, `-Tbss`
/// under 0x400000) restarts the layout there, and its LOAD, the lowest,
/// carries the ELF and program headers on the page below it (the text, a
/// read-only LOAD of their own there), first in the file, as GNU ld lays it
/// out. Loaders that find the program headers from
/// the first LOAD (qemu-user, kernels before 5.18) crashed when they stayed
/// at the base.
#[test]
fn a_named_section_below_the_image_carries_the_headers() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let qemu = Path::new("/usr/bin/qemu-x86_64-static");
    for flags in [&["-no-pie"][..], &["-static"]] {
        for (option, name, addr) in [
            ("-Wl,-Ttext=0x200000", ".text", 0x20_0000),
            ("-Wl,-Tdata=0x100000", ".data", 0x10_0000),
            ("-Wl,-Tbss=0x100000", ".bss", 0x10_0000),
        ] {
            let exe = link_via_gcc(&t, "low.c", HELLO, &[flags, &[option]].concat());
            runs_hello(&exe);
            let l = assert_loads_apart(&exe);
            assert_eq!(section(&exe, name).addr, addr);
            assert_eq!(l[0].offset, 0, "{option}: {l:#x?}");
            if name == ".text" {
                // Kept off the code under `-z separate-code`, as GNU ld
                // maps them: a read-only LOAD of their own below it.
                assert_eq!((l[0].flags.as_str(), l[0].vaddr + PAGE), ("R", addr), "{option}: {l:#x?}");
            } else {
                assert!(l[0].vaddr < addr && addr < l[0].vaddr + l[0].memsz, "{option}: {l:#x?}");
            }
            if qemu.exists() {
                let out = std::process::Command::new(qemu).arg(&exe).output().unwrap();
                assert_eq!(String::from_utf8_lossy(&out.stdout), "hi 42 0 3\n", "{option} {flags:?}: {out:?}");
            }
        }
    }
}

/// `-Ttext` with nothing ahead of the code: its LOAD carries the headers on
/// the page below it, as GNU ld maps them, where they stayed at the
/// unmapped image base that `__ehdr_start` named. A static image's GOT
/// follows the moved text with the writable data, as in GNU ld's layout,
/// rather than stay at the base out of the code's reach.
#[test]
fn text_placed_with_nothing_ahead_maps_the_headers_below_it() {
    if !x86_64_host() {
        return;
    }
    // With a GOT, and without one, which leaves only the text to place.
    for load in ["movq d@GOTPCREL(%rip), %rax\nmovl (%rax), %edi", "movl $40, %edi"] {
        let mut t = TestDir::new();
        t.compile(
            "start.s",
            &format!(
                ".text\n.globl _start\n_start:\n{load}\n\
                 leaq __ehdr_start(%rip), %rcx\n\
                 movzbl 1(%rcx), %ecx\n\
                 subl $67, %ecx\n\
                 addl %ecx, %edi\n\
                 movl $60, %eax\n\
                 syscall\n\
                 .data\n.globl d\nd: .long 40\n"
            ),
            &[],
        );
        let exe = t.link_ok(&["-static", "-Ttext=0x2000000", "--no-relax"]);
        assert_eq!(run(&exe).status.code(), Some(42), "{load}");
        let l = assert_loads_apart(&exe);
        assert_eq!((l[0].offset, l[0].vaddr), (0, 0x1ff_f000), "{l:#x?}");
        assert_eq!(sym_addr(&exe, "__ehdr_start"), 0x1ff_f000);
        if load.contains("GOT") {
            assert!(section(&exe, ".got").addr > 0x200_0000);
        }
    }
}

/// The headers below such a `-Ttext` follow GNU ld in each mode: under
/// `-z separate-code` (x86's default) a read-only LOAD of their own on the
/// page below the code, which they used to share with it; with
/// `-z noseparate-code`, the code's; under -N/-n (multiboot kernels, boot
/// sectors) none at all, where a LOAD at 0xff000 used to map them.
#[test]
fn headers_below_a_placed_text_follow_the_separation_mode() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "start.s",
        ".text\n.globl _start\n_start:\nmovl $42, %edi\nmovl $60, %eax\nsyscall\n\
         .data\n.long 1\n",
        &[],
    );
    let exe = t.link_ok(&["-static", "-Ttext=0x500000"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let l = assert_loads_apart(&exe);
    assert_eq!((l[0].flags.as_str(), l[0].vaddr, l[0].offset), ("R", 0x4f_f000, 0));
    assert!(l[0].filesz < PAGE, "{l:#x?}");
    assert_eq!((l[1].flags.as_str(), l[1].vaddr), ("RE", 0x50_0000), "{l:#x?}");

    let exe = t.link_ok(&["-static", "-z", "noseparate-code", "-Ttext=0x500000"]);
    let l = loads(&exe);
    assert_eq!((l[0].flags.as_str(), l[0].vaddr, l[0].offset), ("RE", 0x4f_f000, 0));

    // So below the image after a build-id note, which stays at the base,
    // and below data placed lower than the base too: they rode in the code's
    // LOAD, and in the data's on the page below it. A --section-start
    // naming no section of the image, lower still, places nothing and
    // changes nothing, as in GNU ld: it put the headers in the code's LOAD.
    for extra in ["--build-id", "-Tdata=0x30000", "--section-start=.nonexistent=0x8000"] {
        let exe = t.link_ok(&["-static", "-Ttext=0x10000", extra]);
        let l = assert_loads_apart(&exe);
        assert_eq!((l[0].flags.as_str(), l[0].vaddr, l[0].offset), ("R", 0xf000, 0), "{extra}: {l:#x?}");
        assert!(l[0].filesz < PAGE, "{extra}: {l:#x?}");
        assert_eq!((l[1].flags.as_str(), l[1].vaddr), ("RE", 0x1_0000), "{extra}: {l:#x?}");
    }
    let exe = t.link_ok(&["-static", "-Ttext=0x10000", "-Tdata=0x30000"]);
    assert_eq!(section(&exe, ".data").addr, 0x3_0000);

    for magic in ["-N", "-n"] {
        let exe = t.link_ok(&["-static", magic, "-Ttext=0x100000"]);
        let l = loads(&exe);
        assert_eq!(l[0].vaddr, 0x10_0000, "{magic}: {l:#x?}");
        assert!(0 < l[0].offset && l[0].offset < PAGE, "{magic}: {l:#x?}");
        assert!(l.iter().all(|load| load.vaddr >= 0x10_0000), "{magic}: {l:#x?}");
    }
}

/// A PIE's .init and PLT remain at their default addresses when only .text
/// moves. Reject a .text start that overlaps those runtime prefix sections.
#[test]
fn pie_text_rejects_overlapping_runtime_prefix_sections() {
    if !x86_64_host() {
        return;
    }
    let t = TestDir::new();
    for start in ["0x1000", "0x100"] {
        let option = format!("-Wl,-Ttext={start}");
        let options = ["-fPIE", "-pie", option.as_str()];
        let (_, out) = gcc_link(&t, "pie.c", HELLO, &options);
        assert!(!out.status.success(), "{}", stderr(&out));
        assert!(stderr(&out).contains("share a 0x1000-byte page"), "{}", stderr(&out));
        let reference = Command::new("gcc")
            .arg("-fuse-ld=bfd")
            .arg(t.path("pie.c"))
            .args(options)
            .arg("-o")
            .arg(t.path("reference"))
            .output()
            .unwrap();
        assert!(!reference.status.success(), "GNU ld accepted overlapping runtime sections");
    }
}

/// A LOAD holding NOBITS sections alone has nothing in the file, but its
/// offset must still be in it: GNU ld gives the lowest congruent to its
/// address, where one past the end made `llvm-objcopy -O binary` refuse the
/// image.
#[test]
fn a_nobits_only_load_names_an_offset_inside_the_file() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("a.s", ".text\n.globl _start\n_start: ret\n.bss\n.space 16\n", &[]);
    for (bss, offset) in [(0xa_0000, 0), (0xa_0010, 0x10)] {
        let script = write_file(
            &t,
            "l.ld",
            format!(
                "SECTIONS {{ .text 0x10000 : {{ *(.text) }} \
                 .bss {bss:#x} (NOLOAD) : {{ *(.bss) }} }}\n"
            ),
        );
        let exe = t.link_ok(&["-T", script.to_str().unwrap()]);
        let l = loads(&exe);
        let load = l.iter().find(|load| load.vaddr == bss).unwrap();
        assert_eq!((load.offset, load.filesz, load.memsz), (offset, 0, 16), "{l:#x?}");
    }
}

/// Exits 37 after reading `.text`, `.rodata`, `.data`, `.bss` and the x86-64
/// large-model `.lrodata`.
const LARGE_RODATA: &str = ".globl _start\n.text\n_start:\n\
    mov ro(%rip), %rdi\n add rw(%rip), %rdi\n add zz(%rip), %rdi\n\
    movabs $lro, %rax\n add (%rax), %rdi\n mov $60, %eax\n syscall\n\
    .section .rodata,\"a\"\nro: .quad 30\n.data\nrw: .quad 4\n.bss\nzz: .zero 8\n\
    .section .lrodata,\"al\",@progbits\nlro: .quad 3\n";

/// `-Ttext` moves the text and what the reference linkers lay out after it.
/// GNU ld 2.44 puts `.lrodata` after `.bss` in any case, and LLD 23 lays it
/// out right after a moved `.text`; neither leaves it at the default image
/// base, where Bald kept it as a stray LOAD far from the rest of the image.
#[test]
fn large_rodata_follows_a_moved_text() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("large.s", LARGE_RODATA, &[]);
    for (flavor, args) in [
        (&[][..], &["-Ttext=0x100000"][..]),
        (&[], &["-Ttext=0x10000", "-z", "noseparate-code"]),
        (&[], &["--section-start=.text=0x800000"]),
        (&["-flavor", "gnu"], &["-Ttext=0x800000"]),
    ] {
        let exe = t.path("large-out");
        let out = Command::new(bald_executable())
            .args(flavor)
            .args(args)
            .arg("-o")
            .arg(&exe)
            .arg(t.path("large.o"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert_eq!(run(&exe).status.code(), Some(37), "{args:?}");
        let text = section(&exe, ".text").addr;
        let lrodata = section(&exe, ".lrodata").addr;
        assert!(lrodata > text, "{args:?}: .lrodata {lrodata:#x}, .text {text:#x}");
        if flavor.is_empty() {
            assert!(lrodata > section(&exe, ".bss").addr, "{args:?}");
        }
        let l = loads(&exe);
        assert!(
            l.iter()
                .filter(|load| flavor.is_empty() || load.offset != 0)
                .all(|load| load.vaddr + PAGE >= text && load.vaddr < text + 0x10_0000),
            "{args:?}: {l:x?}"
        );
    }
}

/// GNU ld 2.44 under `-z noseparate-code` maps the headers, the text and the
/// read-only data with one R+X LOAD (`.text` at 0x4000b0, `.rodata` right
/// after it), whatever `--rosegment` says; the last `-z [no]separate-code`
/// wins. LLD 23, whose default that is, keeps a separate R LOAD unless
/// `--no-rosegment`.
#[test]
fn noseparate_code_folds_read_only_data_into_the_text_as_gnu_ld_does() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    bare(&mut t);
    for (flavor, args, merged) in [
        (&[][..], &["-z", "noseparate-code"][..], true),
        (&[], &["-z", "noseparate-code", "--rosegment"], true),
        (&[], &["-z", "noseparate-code", "-Ttext=0x100000"], true),
        (&[], &["-z", "separate-code", "-z", "noseparate-code"], true),
        (&[], &["-z", "noseparate-code", "-z", "separate-code"], false),
        (&["-flavor", "gnu"], &["-z", "noseparate-code"], false),
        (&["-flavor", "gnu"], &["-z", "noseparate-code", "--no-rosegment"], true),
    ] {
        let exe = t.path("nosep-out");
        let out = Command::new(bald_executable())
            .args(flavor)
            .args(args)
            .arg("-o")
            .arg(&exe)
            .arg(t.path("bare.o"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert_eq!(run(&exe).status.code(), Some(34), "{args:?}");
        let l = loads(&exe);
        let holder = |name: &str| {
            let addr = section(&exe, name).addr;
            l.iter().position(|load| load.vaddr <= addr && addr < load.vaddr + load.memsz).unwrap()
        };
        let rodata = holder(".rodata");
        assert_eq!(rodata == holder(".text"), merged, "{flavor:?} {args:?}: {l:x?}");
        assert_eq!(l[rodata].flags == "RE", merged, "{flavor:?} {args:?}: {l:x?}");
    }
}

/// Exits 34 after reading `.text`, `.rodata` and a note, which ranks ahead of
/// the text with the headers.
const NOTED: &str = ".globl _start\n.text\n_start:\n\
    mov ro(%rip), %rdi\n add nt(%rip), %rdi\n mov $60, %eax\n syscall\n\
    .section .rodata,\"a\"\nro: .quad 30\n\
    .section .note.test,\"a\",@note\nnt: .quad 4\n";

/// Without a read-only segment only what shares a LOAD with code becomes
/// executable. GNU ld 2.44 under `-z noseparate-code -Ttext=ADDR` leaves the
/// headers and a note ahead of the text in an R LOAD of their own (at the
/// image base, or stray there when the text moves below it) while `.rodata`
/// joins the R+X text; lld's `--no-rosegment` likewise ORs only its members'
/// permissions into a LOAD.
#[test]
fn read_only_loads_without_code_stay_non_executable() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("noted.s", NOTED, &[]);
    for (flavor, args) in [
        (&[][..], &["-z", "noseparate-code", "-Ttext=0x100000"][..]),
        (&[], &["-z", "noseparate-code", "-Ttext=0x800000"]),
        (&[], &["--no-rosegment", "-Ttext=0x800000"]),
        (&["-flavor", "gnu"], &["--no-rosegment", "-Ttext=0x800000"]),
    ] {
        let exe = t.path("noted-out");
        let out = Command::new(bald_executable())
            .args(flavor)
            .args(args)
            .arg("-o")
            .arg(&exe)
            .arg(t.path("noted.o"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
        assert_eq!(run(&exe).status.code(), Some(34), "{args:?}");
        let l = loads(&exe);
        let holder = |name: &str| {
            let addr = section(&exe, name).addr;
            l.iter().find(|load| load.vaddr <= addr && addr < load.vaddr + load.memsz).unwrap()
        };
        assert_eq!(
            holder(".note.test").flags,
            if flavor.is_empty() { "R" } else { "RE" },
            "{flavor:?} {args:?}: {l:x?}"
        );
        assert_eq!(holder(".text").flags, "RE", "{flavor:?} {args:?}: {l:x?}");
        let rodata_flags = if flavor.is_empty() && args.contains(&"--no-rosegment") { "R" } else { "RE" };
        assert_eq!(holder(".rodata").flags, rodata_flags, "{flavor:?} {args:?}: {l:x?}");
    }
}

/// LLD 23 maps the ELF and program headers with its first segment, an R+X
/// one under `--no-rosegment`, whatever `-z separate-code` says: two LOADs
/// (R+X, RW) for a static executable. ld.lld mode matches it, and with the
/// read-only segment keeps the headers out of the code as LLD does. (Under
/// a `-Ttext` LLD stretches that LOAD from the image base up to the text;
/// bald keeps the headers in an R LOAD of their own there, see
/// `read_only_loads_without_code_stay_non_executable`.)
#[test]
fn lld_no_rosegment_maps_the_headers_with_the_code() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile("noted-rw.s", &format!("{NOTED}.data\n.quad 0\n"), &[]);
    for args in [
        &["--no-rosegment"][..],
        &["--no-rosegment", "-z", "separate-code"],
        &["--no-rosegment", "-z", "separate-loadable-segments"],
        &["--no-rosegment", "-z", "noseparate-code"],
        &[],
        &["-z", "separate-code"],
        &["-z", "noseparate-code"],
    ] {
        let mut shapes = Vec::new();
        for lld in [true, false] {
            let exe = t.path(if lld { "lld-out" } else { "bald-out" });
            let mut cmd = if lld {
                bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld)
            } else {
                let mut cmd = Command::new(bald_executable());
                cmd.args(["-flavor", "gnu"]);
                cmd
            };
            let out = cmd.args(args).arg("-o").arg(&exe).arg(t.path("noted-rw.o")).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", stderr(&out));
            assert_eq!(run(&exe).status.code(), Some(34), "lld={lld} {args:?}");
            let l = loads(&exe);
            assert_eq!(l[0].offset, 0, "lld={lld} {args:?}: {l:x?}");
            shapes.push(l.into_iter().map(|load| load.flags).collect::<Vec<_>>());
        }
        if args.contains(&"--no-rosegment") {
            assert_eq!(shapes[0], ["RE", "RW"], "LLD {args:?}");
            assert_eq!(shapes[1], shapes[0], "{args:?}");
        } else {
            // LLD's R LOAD also holds the read-only data, which bald lays
            // out after the code, as GNU ld does.
            assert_eq!(shapes[0][0], "R", "LLD {args:?}: {shapes:?}");
            assert_eq!(shapes[1][0], "R", "{args:?}: {shapes:?}");
        }
    }
}

/// Under a linker script LLD 23 starts a LOAD where permissions change, the
/// read-only segment keeping code apart, but not at a skipped page: with
/// `--no-rosegment` the headers, the text and the page-aligned `.rodata`
/// share one R+X LOAD across the gap, as ld.lld mode now lays them out.
/// (Where a script packs the sections onto one page LLD still splits that
/// page between LOADs, which faults; bald keeps one RWE LOAD there.)
#[test]
fn lld_script_segments_follow_permissions_not_page_gaps() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "gaps.s",
        ".globl _start\n.text\n_start:\n mov ro(%rip), %rdi\n add rw(%rip), %rdi\n\
         mov $60, %eax\n syscall\n.section .rodata,\"a\"\nro: .quad 30\n.data\nrw: .quad 4\n",
        &[],
    );
    let script = t.path("gaps.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n . = SIZEOF_HEADERS + 0x400000;\n .text : { *(.text) }\n\
         . = ALIGN(0x1000);\n .rodata : { *(.rodata) }\n . = ALIGN(0x1000);\n\
         .data : { *(.data) }\n .bss : { *(.bss) }\n}\n",
    )
    .unwrap();
    for (args, want) in [(&[][..], &["R", "RE", "R", "RW"][..]), (&["--no-rosegment"], &["RE", "RW"])] {
        let mut shapes = Vec::new();
        for lld in [true, false] {
            let exe = t.path(if lld { "lld-out" } else { "bald-out" });
            let mut cmd = if lld {
                bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld)
            } else {
                let mut cmd = Command::new(bald_executable());
                cmd.args(["-flavor", "gnu"]);
                cmd
            };
            let out = cmd.args(args).arg("-T").arg(&script).arg("-o").arg(&exe).arg(t.path("gaps.o")).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", stderr(&out));
            assert_eq!(run(&exe).status.code(), Some(34), "lld={lld} {args:?}");
            shapes.push(loads(&exe).into_iter().map(|l| l.flags).collect::<Vec<_>>());
        }
        assert_eq!(shapes[0], want, "LLD {args:?}");
        assert_eq!(shapes[1], want, "bald {args:?}");
    }
}

/// Under `-N` LLD 23 writes one RWE LOAD starting at the code: the headers
/// stay unloaded. Under `-n` LLD's separate LOADs share a page and fault;
/// ld.lld mode preserves that compatibility behavior. GNU -N also leaves
/// its headers unloaded, at its own compact file offset.
#[test]
fn lld_magic_layouts_leave_the_headers_unloaded() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "magic.s",
        ".globl _start\n.text\n_start:\n mov ro(%rip), %rdi\n add rw(%rip), %rdi\n\
         mov $60, %eax\n syscall\n.section .rodata,\"a\"\nro: .quad 30\n.data\nrw: .quad 4\n",
        &[],
    );
    let link = |program: &mut Command, flavor: &[&str], magic: &str, out: &str| {
        let exe = t.path(out);
        let status = program.args(flavor).arg(magic).arg("-o").arg(&exe).arg(t.path("magic.o")).output().unwrap();
        assert!(status.status.success(), "{magic}: {}", stderr(&status));
        exe
    };
    let mut lld = bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld);
    let lld_n = link(&mut lld, &[], "-N", "lld-N");
    assert_eq!(run(&lld_n).status.code(), Some(34));
    let lld_n = loads(&lld_n);
    let lld_small_n =
        link(&mut bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::LdLld), &[], "-n", "lld-n");
    let small_n_status = run(&lld_small_n).status;
    let small_n_loads = loads(&lld_small_n);
    for magic in ["-N", "-n"] {
        let exe = link(&mut Command::new(bald_executable()), &["-flavor", "gnu"], magic, "bald-magic");
        let status = run(&exe).status;
        if magic == "-N" {
            assert_eq!(status.code(), Some(34));
        } else {
            assert_eq!(status, small_n_status, "{magic}");
        }
        let l = loads(&exe);
        assert_eq!(l.len(), if magic == "-N" { 1 } else { small_n_loads.len() }, "{magic}: {l:x?}");
        let text = section(&exe, ".text");
        assert_eq!((l[0].offset, l[0].vaddr), (text.offset, text.addr), "{magic}: {l:x?}");
        if magic == "-N" {
            assert_eq!(l[0].offset, lld_n[0].offset, "{l:x?} vs LLD {lld_n:x?}");
            assert_eq!(l[0].filesz, lld_n[0].filesz, "{l:x?} vs LLD {lld_n:x?}");
        }
    }
    let exe = link(&mut Command::new(bald_executable()), &[], "-N", "gnu-N");
    assert_eq!(run(&exe).status.code(), Some(34));
    let reference = link(&mut Command::new("ld"), &[], "-N", "reference-gnu-N");
    assert_eq!(loads(&exe)[0].offset, loads(&reference)[0].offset);
    assert!(loads(&exe)[0].offset > 0);
}
