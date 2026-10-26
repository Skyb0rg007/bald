#![cfg(not(windows))]

//! ELF end-to-end tests: gc inputs.

use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_libc::glibc_static_available;
use bald_test_support_base::elf_tools::{available, readelf_stdout};
use bald_test_support_elf::elf_cache::GC_FODDER;
use bald_test_support_elf::elf_fixtures::EXIT_HELPERS;
use bald_test_support_elf::elf_harness::{driver, plain_with, write_file, x86_64_host};
use std::path::Path;
use std::process::{Command, Output};

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// bald must have exited normally, and not through a panic.
#[track_caller]
fn assert_no_crash(out: &Output, what: &str) {
    let code = out.status.code();
    assert!(
        code.is_some() && code != Some(101),
        "bald crashed on {what}: status={:?}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Copies of `good` with each section header's `fields` (offset, width)
/// overwritten with 0xff.
fn smashed_section_headers(good: &[u8], fields: &[(usize, usize)]) -> Vec<Vec<u8>> {
    let shoff = u64_at(good, 0x28) as usize;
    let shentsize = u16_at(good, 0x3a) as usize;
    let shnum = u16_at(good, 0x3c) as usize;
    let mut variants = Vec::new();
    for si in 0..shnum {
        for &(field, width) in fields {
            let at = shoff + si * shentsize + field;
            if at + width <= good.len() {
                let mut m = good.to_vec();
                m[at..at + width].fill(0xff);
                variants.push(m);
            }
        }
    }
    variants
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(data[at..at + 2].try_into().unwrap())
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// Link `inputs` into `out_name`: bald must refuse cleanly, saying `diagnostic`.
#[track_caller]
fn assert_rejected(t: &TestDir, label: &str, out_name: &str, inputs: &[&Path], diagnostic: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-o"])
        .arg(t.path(out_name))
        .args(inputs)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && out.status.code() != Some(101) && stderr.contains(diagnostic),
        "{label} was not cleanly rejected: status={:?}\nstderr={stderr}",
        out.status
    );
}

#[test]
fn gc_sections_drops_unused_code() {
    if !x86_64_host() {
        return;
    }
    let flags = plain_with(&["-ffunction-sections", "-fdata-sections"]);
    let src = format!("{EXIT_HELPERS}{GC_FODDER}\nvoid _start(void) {{ exit(used(41)); }}");

    let mut t1 = TestDir::new();
    t1.compile("m.c", &src, &flags);
    let kept = t1.link_ok(&[]);
    let mut t2 = TestDir::new();
    t2.compile("m.c", &src, &flags);
    let gcd = t2.link_ok(&["--gc-sections"]);

    assert_eq!(run(&kept).status.code(), Some(42));
    assert_eq!(run(&gcd).status.code(), Some(42));
    let (k, g) = (
        std::fs::metadata(&kept).unwrap().len(),
        std::fs::metadata(&gcd).unwrap().len(),
    );
    assert!(
        g + 4096 <= k,
        "gc-sections did not shrink the output ({k} -> {g})"
    );
}

#[test]
fn gc_sections_collects_individual_merge_fragments() {
    if !x86_64_host() {
        return;
    }
    const SOURCE: &str = r#"
.section .rodata.str1.1,"aMS",@progbits,1
.Ldead_duplicate:
    .asciz "MERGE_DUPLICATE_LIVES"
.Ldead_unique:
    .asciz "MERGE_UNIQUE_MUST_DIE"
.Llive_duplicate:
    .asciz "MERGE_DUPLICATE_LIVES"

.section .text.start,"ax",@progbits
.globl _start
_start:
    lea .Llive_duplicate(%rip), %rax
    movzbl (%rax), %edi
    mov $60, %eax
    syscall

.section .text.dead,"ax",@progbits
.Ldead_code:
    lea .Ldead_duplicate(%rip), %rax
    lea .Ldead_unique(%rip), %rax
    ret
"#;
    // Non-allocated merge fragments all survive while the allocated ones
    // are filtered.
    const NONALLOC: &str = r#"
.section .debug_str,"MS",@progbits,1
    .asciz "DEBUG_MERGE_ONE_MUST_LIVE"
    .asciz "DEBUG_MERGE_TWO_MUST_LIVE"
"#;

    let mut kept = TestDir::new();
    kept.compile("merge.s", SOURCE, &[]);
    kept.compile("nonalloc.s", NONALLOC, &[]);
    let kept_exe = kept.link_ok(&[]);
    assert!(contains(
        &std::fs::read(kept_exe).unwrap(),
        b"MERGE_UNIQUE_MUST_DIE"
    ));

    let mut gcd = TestDir::new();
    gcd.compile("merge.s", SOURCE, &[]);
    gcd.compile("nonalloc.s", NONALLOC, &[]);
    let gcd_exe = gcd.link_ok(&["--gc-sections"]);
    assert_eq!(run(&gcd_exe).status.code(), Some(b'M' as i32));
    let gcd_bytes = std::fs::read(gcd_exe).unwrap();
    assert!(contains(&gcd_bytes, b"MERGE_DUPLICATE_LIVES"));
    assert!(!contains(&gcd_bytes, b"MERGE_UNIQUE_MUST_DIE"));
    for expected in [
        b"DEBUG_MERGE_ONE_MUST_LIVE".as_slice(),
        b"DEBUG_MERGE_TWO_MUST_LIVE".as_slice(),
    ] {
        assert!(
            contains(&gcd_bytes, expected),
            "GC dropped non-allocated merge fragment {}",
            String::from_utf8_lossy(expected)
        );
    }
}

#[test]
fn merge_gc_retained_runs_preserve_neighbors_across_bitmap_words() {
    if !elf_x86_64_host() {
        return;
    }
    for retained in [0, 1, 63, 64, 65, 129, 1025] {
        let mut t = TestDir::new();
        let mut expected = Vec::new();
        for (side, count, keep) in [
            ("left", 33, false),
            ("kept", retained, true),
            ("right", 65, false),
        ] {
            let flags = if keep { "aMSR" } else { "aMS" };
            let mut source = format!(".section .rodata.str1.1,\"{flags}\",@progbits,1\n");
            for i in 0..count {
                let text = format!("MERGE_{side}_{i:04}_BITMAP_EDGE");
                source.push_str(&format!(".L{side}_{i}: .asciz \"{text}\"\n"));
                expected.push((format!("{text}\0"), keep || (side == "right" && i == 64)));
            }
            if side == "right" {
                source.push_str(
                    ".section .text.start,\"ax\",@progbits\n.globl _start\n_start:\n\
                     lea .Lright_64(%rip),%rax\nmovzbl (%rax),%edi\nmov $60,%eax\nsyscall\n",
                );
            }
            t.compile(&format!("{side}.s"), &source, &[]);
        }
        for threads in [1, 4] {
            let exe = t.link_ok(&[
                "--gc-sections",
                "--build-id=none",
                &format!("--threads={threads}"),
            ]);
            assert_eq!(run(&exe).status.code(), Some(b'M' as i32));
            let bytes = std::fs::read(&exe).unwrap();
            for (text, keep) in &expected {
                assert_eq!(
                    contains(&bytes, text.as_bytes()),
                    *keep,
                    "retained={retained}, threads={threads}, {text:?}"
                );
            }
        }
    }
}

#[test]
fn gc_sections_collects_fixed_size_merge_constants() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "constants.s",
        r#"
.section .rodata.cst8,"aM",@progbits,8
.Ldead_constant:
    .quad 0x1122334455667788
.Llive_constant:
    .quad 42
.section .text.start,"ax",@progbits
.globl _start
_start:
    mov .Llive_constant(%rip), %rdi
    mov $60, %eax
    syscall
.section .text.dead,"ax",@progbits
    mov .Ldead_constant(%rip), %rax
    ret
"#,
        &[],
    );
    let exe = t.link_ok(&["--gc-sections"]);
    assert_eq!(run(&exe).status.code(), Some(42));
    let bytes = std::fs::read(exe).unwrap();
    assert!(contains(&bytes, &42u64.to_le_bytes()));
    assert!(!contains(&bytes, &0x1122_3344_5566_7788u64.to_le_bytes()));
}

#[test]
fn gc_sections_glibc_static_still_runs() {
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc static not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "g.c",
        "#include <stdio.h>\nint main(void){puts(\"gc ok\");return 4;}\n",
    );
    let exe = t.path("g.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-static", "-Wl,--gc-sections", "-o"])
            .arg(&exe)
            .arg(&src),
        "gcc/bald",
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "gc ok\n");
    assert_eq!(res.status.code(), Some(4));
}

#[test]
fn rodata_gets_its_own_readonly_segment_after_text() {
    // .rodata in the leading metadata segment is legal, but valgrind and gdb
    // reject that mapping; it gets its own read-only PT_LOAD after .text.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "ro.c",
        "#include <stdio.h>\nconst char m[]=\"in-rodata\";\nint main(void){puts(m);return 0;}\n",
    );
    let exe = t.path("ro.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&src),
        "gcc/bald",
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    let txt = readelf_stdout(&["-lW"], &exe);
    // Segment index of a section, from the "Section to Segment mapping" block.
    let seg_of = |sec: &str| -> Option<usize> {
        let map = txt.split("Section to Segment mapping:").nth(1)?;
        map.lines().find_map(|line| {
            let mut it = line.split_whitespace();
            let idx: usize = it.next()?.parse().ok()?;
            line.split_whitespace().any(|w| w == sec).then_some(idx)
        })
    };
    let rodata_seg = seg_of(".rodata").expect("no .rodata in any segment");
    let text_seg = seg_of(".text").expect("no .text in any segment");
    // .rodata must be its own segment, distinct from and after .text's.
    assert!(
        rodata_seg > text_seg,
        ".rodata segment ({rodata_seg}) must come after .text ({text_seg})"
    );
    // Nor does it share one with writable data or the dynamic metadata.
    assert_ne!(
        seg_of(".data"),
        Some(rodata_seg),
        ".rodata must not share a segment with writable .data"
    );
    assert_ne!(
        seg_of(".dynsym"),
        Some(rodata_seg),
        ".rodata must not share the metadata segment"
    );

    // If valgrind is present, it must accept the section mapping cleanly.
    if available("valgrind") {
        let v = Command::new("valgrind")
            .args(["--quiet"])
            .arg(&exe)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&v.stderr);
        assert!(
            !err.contains("section mapping"),
            "valgrind rejected the layout:\n{err}"
        );
    }
}

#[test]
fn dynamic_link_against_libc_so() {
    // PT_INTERP, DT_NEEDED, lazy PLT, COPY relocations (with glibc's
    // environ/__environ aliases), GLOB_DAT and canonical PLT identity.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc not installed",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "dyn.c",
        r#"
#include <stdio.h>
#include <stdlib.h>
extern char **environ;
int main(void) {
    fprintf(stderr, "stderr works\n");
    char *s = malloc(64);
    snprintf(s, 64, "malloc+snprintf: %d", 40 + 2);
    puts(s);
    if (!environ) return 1;      /* COPY + alias binding */
    if (!stdin) return 2;        /* COPY'd FILE* */
    int (*fp)(const char *) = puts;
    fp("via function pointer");  /* canonical PLT */
    free(s);
    return 33;
}
"#,
    );
    let exe = t.path("dyn.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-no-pie", "-o"])
            .arg(&exe)
            .arg(&src),
        "gcc/bald",
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "malloc+snprintf: 42\nvia function pointer\n"
    );
    assert_eq!(String::from_utf8_lossy(&res.stderr), "stderr works\n");
    assert_eq!(res.status.code(), Some(33));
}

#[test]
fn dynamic_nopie_cxx_exceptions() {
    // In a -no-pie link the CIE's absolute relocation in .eh_frame may be the
    // only reference to the personality routine, which must still be imported.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/g++ not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let src = write_file(
        &t,
        "dexc.cpp",
        r#"
#include <cstdio>
#include <stdexcept>
int main() {
    int caught = 0;
    try { throw std::runtime_error("boom"); }
    catch (const std::exception &e) { caught = 1; printf("caught: %s\n", e.what()); }
    printf("caught=%d\n", caught);
    return caught ? 44 : 1;
}
"#,
    );
    let exe = t.path("dexc.out");
    output_ok(
        driver(&t, "g++")
            .args(["-no-pie", "-fno-pic", "-o"])
            .arg(&exe)
            .arg(&src),
        "g++/bald",
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "caught: boom\ncaught=1\n"
    );
    assert_eq!(res.status.code(), Some(44));
}

#[test]
fn export_dynamic_dlopen_callback() {
    // With -E a dlopened plugin (built by the system linker) resolves an
    // undefined symbol against the executable's .dynsym and .gnu.hash.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let plugin_src = write_file(
        &t,
        "plugin.c",
        r#"
#include <stdio.h>
extern int host_value(int x);   /* defined in the executable, found via -E */
int plugin_run(void) {
    int r = host_value(20);
    printf("plugin: host_value(20)=%d\n", r);
    return r;
}
"#,
    );
    let plugin_so = t.path("plugin.so");
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&plugin_so)
            .arg(&plugin_src),
        "gcc",
    );

    let host_src = write_file(
        &t,
        "host.c",
        format!(
            r#"
#include <stdio.h>
#include <dlfcn.h>
int host_value(int x) {{ return x * 21; }}
int main(void) {{
    void *h = dlopen("{}", RTLD_NOW);
    if (!h) {{ printf("dlopen failed: %s\n", dlerror()); return 1; }}
    int (*run)(void) = (int(*)(void))dlsym(h, "plugin_run");
    if (!run) {{ printf("dlsym failed\n"); return 2; }}
    int r = run();
    dlclose(h);
    printf("host: got %d\n", r);
    return r == 420 ? 42 : 3;
}}
"#,
            plugin_so.display()
        ),
    );
    let exe = t.path("host.out");
    output_ok(
        driver(&t, "gcc")
            .args(["-Wl,-E", "-o"])
            .arg(&exe)
            .arg(&host_src)
            .arg("-ldl"),
        "gcc/bald",
    );
    let res = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&res.stdout),
        "plugin: host_value(20)=420\nhost: got 420\n"
    );
    assert_eq!(res.status.code(), Some(42));
}

#[test]
fn cyclic_response_files_are_rejected_without_crashing() {
    let t = TestDir::new();
    let first = t.path("first response.rsp");
    let second = t.path("second response.rsp");
    std::fs::write(&first, format!("\"@{}\"\n", second.display())).unwrap();
    std::fs::write(&second, format!("\"@{}\"\n", first.display())).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(t.path("out"))
        .arg(format!("@{}", first.display()))
        .output()
        .expect("run bald");
    assert_eq!(
        out.status.code(),
        Some(1),
        "cyclic response file crashed or unexpectedly linked:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("response-file nesting exceeds 64 levels"),
        "unexpected diagnostic: {stderr}"
    );
}

#[test]
fn nested_response_files_honor_mid_token_escapes() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "response.s",
        ".text\n.globl _start\n_start:\n mov $60,%eax\n mov $42,%edi\n syscall\n",
        &[],
    );
    let spaced_obj = t.path("object with spaces.o");
    std::fs::rename(obj, &spaced_obj).unwrap();
    let leaf = t.path("leaf response.rsp");
    let top = t.path("top response.rsp");
    let escape_spaces = |path: &Path| path.display().to_string().replace(' ', "\\ ");
    std::fs::write(&leaf, format!("-e _start {}\n", escape_spaces(&spaced_obj))).unwrap();
    std::fs::write(&top, format!("@{}\n", escape_spaces(&leaf))).unwrap();

    let exe = t.path("response.out");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&exe)
        .arg(format!("@{}", top.display()))
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "nested response link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn response_files_honor_mid_token_quotes_and_gnu_whitespace() {
    if !x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let obj = t.compile(
        "response-grammar.s",
        ".text\n.globl _start\n_start:\n mov $60,%eax\n mov $42,%edi\n syscall\n",
        &[],
    );
    let spaced_obj = t.path("quoted 'single' \"double\" \\ object with spaces.o");
    std::fs::rename(obj, &spaced_obj).unwrap();
    let leaf = t.path("quoted leaf response.rsp");
    let top = t.path("quoted top response.rsp");
    let quote_middle = |path: &Path| {
        let text = path.display().to_string();
        let first = text.find(' ').expect("test path contains spaces");
        let last = text.rfind(' ').unwrap();
        format!(
            "{}\"{}\"{}",
            &text[..first],
            &text[first..=last],
            &text[last + 1..]
        )
    };
    let quote_with_escapes = |path: &Path| {
        format!(
            "'{}'",
            path.display()
                .to_string()
                .replace('\\', "\\\\")
                .replace('\'', "\\'")
        )
    };
    // GNU's response grammar permits escapes of ordinary bytes and quote
    // spans concatenated with bare text. Vertical tab is C `isspace`, even
    // though Rust intentionally omits it from `is_ascii_whitespace`.
    std::fs::write(
        &leaf,
        format!(
            "-\\e\x0b_st'art'\x0c{}\r\n",
            quote_with_escapes(&spaced_obj)
        ),
    )
    .unwrap();
    std::fs::write(&top, format!("@{}\n", quote_middle(&leaf))).unwrap();

    let exe = t.path("response-grammar.out");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("--no-fork")
        .arg("-o")
        .arg(&exe)
        .arg(format!("@{}", top.display()))
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "GNU response grammar link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(42));
}

#[test]
fn malformed_objects_are_rejected_without_crashing() {
    if !x86_64_host() {
        return;
    }
    // Truncations and smashed section-header fields (sizes, offsets, links,
    // sh_info) must be rejected without a panic or a signal.
    let mut t = TestDir::new();
    let obj = t.compile(
        "victim.c",
        "extern int ext(int);\nint data[4];\nint f(int x){ return ext(x) + data[x&3]; }\n",
        &["-O2", "-fno-pic"],
    );
    let good = std::fs::read(&obj).unwrap();
    assert_eq!(&good[..4], b"\x7fELF");

    let mut variants: Vec<Vec<u8>> = Vec::new();
    for cut in [
        64usize,
        128,
        200,
        good.len() / 2,
        good.len().saturating_sub(8),
    ] {
        if cut < good.len() {
            variants.push(good[..cut].to_vec());
        }
    }
    variants.extend(smashed_section_headers(
        &good,
        &[(0x18, 8), (0x20, 8), (0x28, 4), (0x2c, 4), (0x38, 8)],
    ));

    for (i, v) in variants.iter().enumerate() {
        let p = t.path(&format!("m{i}.o"));
        std::fs::write(&p, v).unwrap();
        // -shared tolerates the undefined symbols, carrying the corruption on
        // into layout and write.
        for extra in [&[][..], &["-shared"][..]] {
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .arg("-o")
                .arg(t.path(&format!("m{i}.out")))
                .args(extra)
                .arg(&p)
                .output()
                .expect("run bald");
            // A valid-enough variant may also link.
            assert_no_crash(
                &out,
                &format!("malformed input variant {i} (args {extra:?})"),
            );
        }
    }
}

/// The section-header offset of the section named `name`.
fn section_header_at(data: &[u8], name: &str) -> usize {
    let shoff = u64_at(data, 0x28) as usize;
    let shentsize = u16_at(data, 0x3a) as usize;
    let shnum = u16_at(data, 0x3c) as usize;
    let shstrtab = shoff + u16_at(data, 0x3e) as usize * shentsize;
    let names = u64_at(data, shstrtab + 0x18) as usize;
    (0..shnum)
        .map(|i| shoff + i * shentsize)
        .find(|&at| {
            let start = names + u32_at(data, at) as usize;
            let end = start + data[start..].iter().position(|&b| b == 0).unwrap();
            &data[start..end] == name.as_bytes()
        })
        .unwrap_or_else(|| panic!("no section {name}"))
}

#[test]
fn bad_relocation_offsets_targets_and_alignments_are_rejected() {
    if !x86_64_host() {
        return;
    }
    // Each of these once linked "successfully": a wrapped offset check let
    // r_offset = 2^64-1 write before the section, a relocation table naming
    // a missing or impossible target was dropped, and a 2^40 alignment
    // padded the output toward a terabyte.
    let mut t = TestDir::new();
    let obj = t.compile(
        "victim.c",
        "int data[4];\nint g(int x){ return x; }\nint f(int x){ return g(x) + data[x&3]; }\n",
        &["-O0", "-fPIC", "-g"],
    );
    let good = std::fs::read(&obj).unwrap();
    let link = |input: &Path, out: &str| {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-shared", "-o"])
            .arg(t.path(out))
            .arg(input)
            .output()
            .unwrap()
    };
    let baseline = link(&obj, "good.so");
    assert!(
        baseline.status.success(),
        "{}",
        String::from_utf8_lossy(&baseline.stderr)
    );
    let rela_text = section_header_at(&good, ".rela.text");
    let rela_debug = section_header_at(&good, ".rela.debug_info");
    let data = section_header_at(&good, ".bss");
    let entries = |header: usize| u64_at(&good, header + 0x18) as usize;
    let rela_text_index = (rela_text - u64_at(&good, 0x28) as usize) / 64;
    // (what, file offset, value, value width, expected diagnostic)
    let cases = [
        (
            "text offset",
            entries(rela_text),
            u64::MAX,
            8,
            "is outside its",
        ),
        (
            "text offset past the end",
            entries(rela_text),
            1 << 20,
            8,
            "is outside its",
        ),
        (
            "debug offset",
            entries(rela_debug),
            u64::MAX,
            8,
            "is outside its",
        ),
        (
            "missing target",
            rela_text + 0x2c,
            500,
            4,
            "invalid target section",
        ),
        (
            "self target",
            rela_text + 0x2c,
            rela_text_index as u64,
            4,
            "invalid target section",
        ),
        ("huge alignment", data + 0x30, 1 << 40, 8, "is too large"),
    ];
    for (i, &(label, at, value, width, diagnostic)) in cases.iter().enumerate() {
        let mut bad = good.clone();
        if width == 8 {
            put_u64(&mut bad, at, value);
        } else {
            put_u32(&mut bad, at, value as u32);
        }
        let input = t.path(&format!("bad{i}.o"));
        std::fs::write(&input, &bad).unwrap();
        let out = link(&input, &format!("bad{i}.so"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && out.status.code() != Some(101) && stderr.contains(diagnostic),
            "{label} was not cleanly rejected: status={:?}\nstderr={stderr}",
            out.status
        );
    }
}

#[test]
fn huge_section_size_is_rejected_without_crashing() {
    if !x86_64_host() {
        return;
    }
    // A fuzzer's object with a PROGBITS sh_size of 0xffff_ffff_ffff_ffff.
    let obj = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/malformed_huge_section.o"
    );
    let t = TestDir::new();
    for extra in [&[][..], &["-shared"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(t.path("huge.out"))
            .args(extra)
            .arg(obj)
            .output()
            .expect("run bald");
        assert_no_crash(&out, &format!("huge-section object (args {extra:?})"));
    }
}

#[test]
fn malformed_shared_object_is_rejected_without_crashing() {
    // The DSO reader indexes string tables and version records by fields a
    // corrupt file controls.
    if !bald_test_support_dynamic::prerequisites::runtime_host(
        glibc_static_available,
        "skipping: glibc/gcc not available",
    ) {
        return;
    }
    let t = TestDir::new();
    let libsrc = write_file(
        &t,
        "vd.c",
        "int pub(int x){return x+1;}\nint priv(int x){return x*2;}\n",
    );
    let script = write_file(&t, "vd.map", "V_1 {\n global: pub;\n local: *;\n};\n");
    let so = t.path("libvd.so");
    // Build a versioned DSO (verdef / .gnu.version_d) with the system linker.
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc)
            .arg(format!("-Wl,--version-script={}", script.display()))
            .args(["-Wl,-soname,libvd.so"]),
        "gcc -shared",
    );
    let good = std::fs::read(&so).unwrap();

    // A user object that references the DSO, so the DSO is actually parsed.
    let usrc = write_file(
        &t,
        "u.c",
        "extern int pub(int);\nint main(void){return pub(1);}\n",
    );
    let uobj = t.path("u.o");
    Command::new("cc")
        .args(["-c", "-fpic", "-o"])
        .arg(&uobj)
        .arg(&usrc)
        .output()
        .unwrap();

    let mut variants = vec![good[..good.len() / 2].to_vec()];
    variants.extend(smashed_section_headers(
        &good,
        &[(0x18, 8), (0x20, 8), (0x28, 4)],
    ));
    for (i, v) in variants.iter().enumerate() {
        let p = t.path(&format!("bad{i}.so"));
        std::fs::write(&p, v).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(&format!("bad{i}.out")))
            .arg(&uobj)
            .arg(&p)
            .output()
            .expect("run bald");
        assert_no_crash(&out, &format!("malformed DSO variant {i}"));
    }
}

#[test]
fn elf_table_contract_violations_are_rejected() {
    if !x86_64_host() {
        return;
    }

    let mut t = TestDir::new();
    let consumer = t.obj(
        "table-contract-consumer.s",
        ".text\n.globl _start\n_start:\n call probe@PLT\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let source = write_file(
        &t,
        "table-contract-provider.c",
        "int probe(void) { return 7; }\n",
    );
    let shared = t.path("libtable-contract.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-nostdlib", "-o"])
            .arg(&shared)
            .arg(&source)
            .arg("-Wl,-soname,libtable-contract.so"),
        "cc",
    );

    let good = std::fs::read(&shared).unwrap();
    assert_eq!(&good[..4], b"\x7fELF");

    let shoff = u64_at(&good, 0x28) as usize;
    let shentsize = u16_at(&good, 0x3a) as usize;
    let shnum = u16_at(&good, 0x3c) as usize;
    assert_eq!(shentsize, 64);
    let shdr = |index: usize| shoff + index * shentsize;
    let dynsym_index = (0..shnum)
        .find(|&index| u32_at(&good, shdr(index) + 4) == 11)
        .expect("SHT_DYNSYM");
    let dynamic_index = (0..shnum)
        .find(|&index| u32_at(&good, shdr(index) + 4) == 6)
        .expect("SHT_DYNAMIC");
    let dynsym = shdr(dynsym_index);
    let dynamic = shdr(dynamic_index);
    let dynstr_index = u32_at(&good, dynsym + 40) as usize;
    assert!(dynstr_index < shnum);
    let dynstr = shdr(dynstr_index);
    assert_eq!(u32_at(&good, dynstr + 4), 3);
    let dynstr_offset = u64_at(&good, dynstr + 24) as usize;
    let dynstr_size = u64_at(&good, dynstr + 32);
    let dynsym_offset = u64_at(&good, dynsym + 24) as usize;
    let dynsym_size = u64_at(&good, dynsym + 32) as usize;
    let dynsym_count = dynsym_size / 24;
    let first_global = u32_at(&good, dynsym + 44) as usize;
    assert!(first_global < dynsym_count);
    let dynamic_offset = u64_at(&good, dynamic + 24) as usize;
    let dynamic_size = u64_at(&good, dynamic + 32) as usize;
    let soname = (0..dynamic_size / 16)
        .map(|index| dynamic_offset + index * 16)
        .find(|&at| u64_at(&good, at) == 14)
        .expect("DT_SONAME");

    let mut variants: Vec<(&str, Vec<u8>, &str)> = Vec::new();
    for value in [0u16, 65] {
        let mut bad = good.clone();
        put_u16(&mut bad, 0x3a, value);
        variants.push(("DSO e_shentsize", bad, "section header entry size"));
    }
    for value in [0u64, 32] {
        let mut bad = good.clone();
        put_u64(&mut bad, dynsym + 56, value);
        variants.push(("dynsym sh_entsize", bad, "invalid dynsym entry size"));
    }
    let mut bad = good.clone();
    put_u32(&mut bad, dynsym + 44, dynsym_count as u32 + 1);
    variants.push(("dynsym sh_info", bad, "dynsym sh_info"));

    let mut bad = good.clone();
    put_u32(&mut bad, dynstr + 4, 1);
    variants.push(("dynsym sh_link type", bad, "dynsym string table has type"));

    let mut bad = good.clone();
    bad[dynstr_offset + dynstr_size as usize - 1] = b'x';
    variants.push((
        "unterminated dynstr",
        bad,
        ".dynstr must begin and end with a NUL byte",
    ));

    let mut bad = good.clone();
    put_u64(&mut bad, soname + 8, dynstr_size);
    variants.push(("DT_SONAME offset", bad, "DT_SONAME string offset"));

    let mut bad = good.clone();
    put_u64(&mut bad, soname, 1);
    put_u64(&mut bad, soname + 8, dynstr_size);
    variants.push(("DT_NEEDED offset", bad, "DT_NEEDED string offset"));

    let mut bad = good;
    put_u32(
        &mut bad,
        dynsym_offset + first_global * 24,
        dynstr_size as u32,
    );
    variants.push(("dynsym name offset", bad, "dynsym name offset"));

    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path("table-contract-good.out"))
            .arg(&consumer)
            .arg(&shared),
        "valid control link",
    );

    assert_rejected_variants(&t, "table-contract", &consumer, &variants);

    // The same ELF-header invariant applies to ordinary objects before any
    // section table is cast.
    let object_good = std::fs::read(&consumer).unwrap();
    for value in [0u16, 65] {
        let mut bad = object_good.clone();
        put_u16(&mut bad, 0x3a, value);
        let path = write_file(&t, &format!("bad-object-shentsize-{value}.o"), bad);
        assert_rejected(
            &t,
            &format!("object e_shentsize={value}"),
            &format!("bad-object-shentsize-{value}.out"),
            &[&path],
            "section header entry size",
        );
    }

    let object_shoff = u64_at(&object_good, 0x28) as usize;
    let object_shentsize = u16_at(&object_good, 0x3a) as usize;
    let object_shnum = u16_at(&object_good, 0x3c) as usize;
    let object_shdr = |index: usize| object_shoff + index * object_shentsize;
    let object_shstr_index = u16_at(&object_good, 0x3e) as usize;
    let object_shstr = object_shdr(object_shstr_index);
    let object_shstr_offset = u64_at(&object_good, object_shstr + 24) as usize;
    let object_shstr_size = u64_at(&object_good, object_shstr + 32) as usize;
    let object_symtab = (0..object_shnum)
        .map(object_shdr)
        .find(|&at| u32_at(&object_good, at + 4) == 2)
        .expect("object SHT_SYMTAB");
    let object_strtab = object_shdr(u32_at(&object_good, object_symtab + 40) as usize);
    let object_strtab_offset = u64_at(&object_good, object_strtab + 24) as usize;
    let object_strtab_size = u64_at(&object_good, object_strtab + 32) as usize;
    let object_symtab_offset = u64_at(&object_good, object_symtab + 24) as usize;
    let object_first_global = u32_at(&object_good, object_symtab + 44) as usize;
    let mut object_variants: Vec<(&str, Vec<u8>, &str)> = Vec::new();

    let mut bad = object_good.clone();
    put_u32(
        &mut bad,
        object_shdr(1),
        u32::try_from(object_shstr_size).unwrap(),
    );
    object_variants.push(("object section name", bad, "section 1 name offset"));

    let mut bad = object_good.clone();
    put_u32(
        &mut bad,
        object_symtab_offset + object_first_global * 24,
        u32::try_from(object_strtab_size).unwrap(),
    );
    object_variants.push(("object symbol name", bad, "name offset"));

    let mut bad = object_good.clone();
    bad[object_shstr_offset + object_shstr_size - 1] = b'x';
    object_variants.push((
        "object unterminated shstrtab",
        bad,
        "section-name string table must begin and end with a NUL byte",
    ));

    let mut bad = object_good;
    bad[object_strtab_offset + object_strtab_size - 1] = b'x';
    object_variants.push((
        "object unterminated strtab",
        bad,
        "symbol string table must begin and end with a NUL byte",
    ));

    for (index, (label, bytes, diagnostic)) in object_variants.iter().enumerate() {
        let path = write_file(&t, &format!("bad-object-string-{index}.o"), bytes);
        assert_rejected(
            &t,
            label,
            &format!("bad-object-string-{index}.out"),
            &[&path],
            diagnostic,
        );
    }

    // Archive members take a bytewise summary path before full parsing. Keep
    // that path on the same fixed-width ELF64 contract too.
    let archive_caller = t.obj(
        "table-contract-archive-caller.s",
        ".text\n.globl _start\n_start:\n call archive_probe\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let archive_member = t.obj(
        "table-contract-archive-member.s",
        ".text\n.globl archive_probe\narchive_probe:\n mov $9,%eax\n ret\n",
        &[],
    );
    let archive = t.archive("libtable-contract.a", &[&archive_member], "rcs");
    let mut archive_bytes = std::fs::read(&archive).unwrap();
    let member_start = archive_bytes
        .windows(4)
        .position(|bytes| bytes == b"\x7fELF")
        .expect("ELF archive member");
    put_u16(&mut archive_bytes, member_start + 0x3a, 0);
    let bad_archive = write_file(&t, "libtable-contract-bad.a", archive_bytes);
    assert_rejected(
        &t,
        "archive-member e_shentsize",
        "bad-archive-shentsize.out",
        &[&archive_caller, &bad_archive],
        "section header entry size",
    );
}

#[test]
fn elf_version_graph_contract_violations_are_rejected() {
    if !x86_64_host() {
        return;
    }

    let mut t = TestDir::new();
    let consumer = t.obj(
        "version-graph-consumer.s",
        ".text\n.globl _start\n_start:\n call version_probe@PLT\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let provider = write_file(
        &t,
        "version-graph-provider.c",
        "int version_probe(void) { return 11; }\n",
    );
    let map = write_file(
        &t,
        "version-graph.map",
        "VERSION_1 { global: version_probe; local: *; };\n",
    );
    let shared = t.path("libversion-graph.so");
    output_ok(
        Command::new("cc")
            .args(["-shared", "-fPIC", "-nostdlib", "-o"])
            .arg(&shared)
            .arg(&provider)
            .arg(format!("-Wl,--version-script={}", map.display()))
            .arg("-Wl,-soname,libversion-graph.so"),
        "cc",
    );

    let good = std::fs::read(&shared).unwrap();

    let shoff = u64_at(&good, 0x28) as usize;
    let shentsize = u16_at(&good, 0x3a) as usize;
    let shnum = u16_at(&good, 0x3c) as usize;
    let shdr = |index: usize| shoff + index * shentsize;
    let section = |sh_type| {
        (0..shnum)
            .map(shdr)
            .find(|&at| u32_at(&good, at + 4) == sh_type)
            .unwrap()
    };
    let dynsym = section(11);
    let versym = section(0x6fff_ffff);
    let verdef = section(0x6fff_fffd);
    let dynsym_offset = u64_at(&good, dynsym + 24) as usize;
    let dynsym_count = u64_at(&good, dynsym + 32) as usize / 24;
    let first_global = u32_at(&good, dynsym + 44) as usize;
    let versym_offset = u64_at(&good, versym + 24) as usize;
    let versioned_definition = (first_global..dynsym_count)
        .find(|&index| {
            let defined = u16_at(&good, dynsym_offset + index * 24 + 6) != 0;
            let version = u16_at(&good, versym_offset + index * 2) & 0x7fff;
            defined && version > 1
        })
        .expect("versioned dynamic definition");
    let verdef_offset = u64_at(&good, verdef + 24) as usize;
    let verdef_size = u64_at(&good, verdef + 32) as u32;
    let first_aux_offset = u32_at(&good, verdef_offset + 12);
    assert_ne!(first_aux_offset, 0);
    assert_ne!(u32_at(&good, verdef_offset + 16), 0);
    let verdef_strtab = shdr(u32_at(&good, verdef + 40) as usize);
    let verdef_strtab_size = u64_at(&good, verdef_strtab + 32) as u32;

    let mut variants: Vec<(&str, Vec<u8>, &str)> = Vec::new();
    for value in [0u64, 4] {
        let mut bad = good.clone();
        put_u64(&mut bad, versym + 56, value);
        variants.push(("versym sh_entsize", bad, "invalid versym entry size"));
    }
    let mut bad = good.clone();
    put_u16(&mut bad, versym_offset + versioned_definition * 2, 0x123);
    variants.push(("unknown versym index", bad, "with no version definition"));

    let mut bad = good.clone();
    put_u32(&mut bad, verdef + 4, 0);
    variants.push(("missing verdef", bad, "with no version definition"));

    let mut bad = good.clone();
    put_u32(&mut bad, verdef_offset + 16, verdef_size + 64);
    variants.push(("out-of-section vd_next", bad, "vd_next offset"));

    let mut bad = good.clone();
    put_u32(&mut bad, verdef_offset + 12, verdef_size + 64);
    variants.push(("out-of-section vd_aux", bad, "vd_aux offset"));

    let mut bad = good.clone();
    put_u32(
        &mut bad,
        verdef_offset + first_aux_offset as usize,
        verdef_strtab_size,
    );
    variants.push(("out-of-range version name", bad, "verdef name offset"));

    output_ok(
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path("version-graph-good.out"))
            .arg(&consumer)
            .arg(&shared),
        "valid versioned control",
    );

    assert_rejected_variants(&t, "version-graph", &consumer, &variants);
}

#[test]
fn merge_gc_preserves_named_roots_and_deduplicates_dense_and_sparse_strings() {
    if !elf_x86_64_host() {
        return;
    }
    for length in [16, 4096] {
        let mut t = TestDir::new();
        let live = "A".repeat(length);
        let dead = "D".repeat(length);
        let named = "N".repeat(length);
        let second = "Q".repeat(length);
        let local = "L".repeat(length);
        t.compile(
            "roots.s",
            &format!(
                r#"
.section .rodata.str1.1,"aMS",@progbits,1
.Ldead: .asciz "{dead}"
.Llive: .asciz "{live}"
.section .text.start,"ax",@progbits
.globl _start
_start:
    lea .Llive(%rip), %rax
    movzbl 1(%rax), %edi
    mov $60, %eax
    syscall
"#
            ),
            &[],
        );
        t.compile(
            "duplicates.s",
            &format!(
                r#"
.section .rodata.str1.1,"aMS",@progbits,1
.Lduplicate: .asciz "{live}"
.globl named_merge_root
named_merge_root: .asciz "{named}"
.Lspacer: .asciz "UNREFERENCED_SPACER_MUST_DIE"
.globl another_merge_root
another_merge_root: .asciz "{second}"
.local local_merge_root
local_merge_root: .asciz "{local}"
.section .debug_str,"MS",@progbits,1
    .asciz "UNREFERENCED_DEBUG_MUST_SURVIVE"
"#
            ),
            &[],
        );
        let exe = t.link_ok(&["--gc-sections", "--build-id=none"]);
        assert_eq!(run(&exe).status.code(), Some(b'A' as i32));
        let bytes = std::fs::read(&exe).unwrap();
        let occurrences =
            |needle: &[u8]| bytes.windows(needle.len()).filter(|w| *w == needle).count();
        assert_eq!(occurrences(live.as_bytes()), 1);
        assert_eq!(occurrences(dead.as_bytes()), 0);
        assert_eq!(occurrences(named.as_bytes()), 1);
        assert_eq!(occurrences(second.as_bytes()), 1);
        assert_eq!(occurrences(local.as_bytes()), 1);
        assert_eq!(occurrences(b"UNREFERENCED_SPACER_MUST_DIE"), 0);
        assert_eq!(occurrences(b"UNREFERENCED_DEBUG_MUST_SURVIVE"), 1);

        // A prior no-GC parse must not hide named roots when the same cache
        // is used for GC. Remove each output to require materialization.
        output_ok(
            Command::new(env!("CARGO_BIN_EXE_bald"))
                .args([
                    "--no-fork",
                    "--incremental",
                    "--stats",
                    "--build-id=none",
                    "--gc-sections",
                ])
                .args(&t.objects)
                .arg("-o")
                .arg(&exe)
                .env("BALD_CACHE", "0"),
            "fresh incremental merge GC",
        );
        let fresh_gc = std::fs::read(&exe).unwrap();
        for gc in [false, false, true, true, false, true] {
            std::fs::remove_file(&exe).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
            command
                .args(["--no-fork", "--incremental", "--stats", "--build-id=none"])
                .args(&t.objects)
                .arg("-o")
                .arg(&exe)
                .env("BALD_CACHE", t.path("transition-cache"));
            if gc {
                command.arg("--gc-sections");
            }
            output_ok(&mut command, "cached merge GC transition");
            let current = std::fs::read(&exe).unwrap();
            assert!(contains(&current, named.as_bytes()));
            assert!(contains(&current, second.as_bytes()));
            assert!(contains(&current, local.as_bytes()));
            assert_eq!(run(&exe).status.code(), Some(b'A' as i32));
            if gc {
                assert_eq!(current, fresh_gc);
            } else {
                assert!(contains(&current, dead.as_bytes()));
            }
        }
    }
}

/// GNU ld ignores --export-dynamic where it makes no dynamic symbol table,
/// a non-PIE executable without shared libraries (every -static one): the
/// exports are no GC roots there. A PIE, static or not, keeps them.
#[test]
fn export_dynamic_roots_nothing_without_a_dynamic_symbol_table() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "exports.s",
        ".section .text._start,\"ax\"\n.globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .section .text.unused,\"ax\"\n.globl unused\nunused:\n call missing\n",
        &[],
    );
    for flags in [&[][..], &["-static"]] {
        let mut args = vec!["--gc-sections", "--export-dynamic"];
        args.extend_from_slice(flags);
        let exe = t.link_ok(&args);
        assert_eq!(run(&exe).status.code(), Some(0));
    }
    for flags in [&["-pie"][..], &["-static", "-pie"]] {
        let mut args = vec!["--gc-sections", "--export-dynamic"];
        args.extend_from_slice(flags);
        let (_, out) = t.link(&args);
        assert!(!out.status.success(), "{flags:?}: an export lost its root");
        assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));
    }
}

/// --export-dynamic-symbol (globs too) and --dynamic-list export their names
/// from an executable, so --gc-sections keeps their sections, as in GNU ld
/// and lld, rather than exporting a collected one as an absolute zero.
#[test]
fn dynamic_list_exports_are_gc_roots_in_an_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "exports.s",
        ".section .text._start,\"ax\"\n.globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .section .text.keepe,\"ax\"\n.globl keepe\n.type keepe,@function\nkeepe:\n ret\n\
         .section .text.keepu,\"ax\"\n.globl keepu\n.type keepu,@function\nkeepu:\n ret\n\
         .section .text.drop,\"ax\"\n.globl drop\n.type drop,@function\ndrop:\n ret\n",
        &[],
    );
    let list = t.path("exports.list");
    std::fs::write(&list, "{ keepe; };\n").unwrap();
    let list = format!("--dynamic-list={}", list.display());
    for (option, kept) in [
        ("--export-dynamic-symbol=keepe", &["keepe"][..]),
        ("--export-dynamic-symbol=keep*", &["keepe", "keepu"]),
        (list.as_str(), &["keepe"]),
    ] {
        let exe = t.link_ok(&["-pie", "--gc-sections", option]);
        let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
        for name in kept {
            let line = dynsyms
                .lines()
                .find(|line| line.split_whitespace().last() == Some(*name))
                .unwrap_or_else(|| panic!("{option}: {name} not exported:\n{dynsyms}"));
            assert!(
                !line.contains(" ABS "),
                "{option}: {name} lost its section: {line}"
            );
        }
        assert!(
            !dynsyms.contains(" drop"),
            "{option}: drop exported:\n{dynsyms}"
        );
    }
}

/// `extern "C++"` entries in a --dynamic-list match demangled names, as in
/// GNU ld and lld, and export (and keep) those definitions too.
#[test]
fn dynamic_list_cpp_entries_export_from_an_executable() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "cpp.s",
        ".section .text._start,\"ax\"\n.globl _start\n_start:\n mov $60, %eax\n xor %edi, %edi\n syscall\n\
         .section .text.f,\"ax\"\n.globl _ZN2ns1fEv\n.type _ZN2ns1fEv,@function\n_ZN2ns1fEv:\n ret\n\
         .section .text.g,\"ax\"\n.globl _ZN2ns1gEi\n.type _ZN2ns1gEi,@function\n_ZN2ns1gEi:\n ret\n\
         .section .text.drop,\"ax\"\n.globl drop\n.type drop,@function\ndrop:\n ret\n",
        &[],
    );
    let list = t.path("cpp.list");
    std::fs::write(&list, "{ extern \"C++\" { \"ns::f()\"; ns::g*; }; };\n").unwrap();
    let list = format!("--dynamic-list={}", list.display());
    let exe = t.link_ok(&["-pie", "--gc-sections", &list]);
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    for name in ["_ZN2ns1fEv", "_ZN2ns1gEi"] {
        let line = dynsyms
            .lines()
            .find(|line| line.split_whitespace().last() == Some(name))
            .unwrap_or_else(|| panic!("{name} not exported:\n{dynsyms}"));
        assert!(!line.contains(" ABS "), "{name} lost its section: {line}");
    }
    assert!(!dynsyms.contains(" drop"), "drop exported:\n{dynsyms}");
}

fn assert_rejected_variants(
    t: &TestDir,
    stem: &str,
    consumer: &Path,
    variants: &[(&str, Vec<u8>, &str)],
) {
    for (index, (label, bytes, diagnostic)) in variants.iter().enumerate() {
        let path = write_file(t, &format!("{stem}-{index}.so"), bytes);
        assert_rejected(
            t,
            label,
            &format!("{stem}-{index}.out"),
            &[consumer, &path],
            diagnostic,
        );
    }
}
