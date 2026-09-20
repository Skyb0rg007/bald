#![cfg(not(windows))]

//! ELF end-to-end tests: gc inputs.

use bald_test_support_base::elf_core::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_elf::elf_fixtures::*;
use std::{path::Path, process::Command};

#[test]
fn gc_sections_drops_unused_code() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let flags: Vec<&str> = PLAIN
        .iter()
        .copied()
        .chain(["-ffunction-sections", "-fdata-sections"])
        .collect();
    let src = format!(
        "{EXIT_HELPERS}
int used(int x) {{ return x + 1; }}
int unused_fn(int x) {{
    volatile int big[512];
    for (int i = 0; i < 512; i++) big[i] = x * i;
    return big[7];
}}
const char unused_blob[4096] = {{ 1 }};
void _start(void) {{ exit(used(41)); }}"
    );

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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    // Every fragment in a name whose contributors are all non-allocated
    // (`.debug_str`) must survive GC even while the allocated merge group
    // above is filtered.
    const NONALLOC: &str = r#"
.section .debug_str,"MS",@progbits,1
    .asciz "DEBUG_MERGE_ONE_MUST_LIVE"
    .asciz "DEBUG_MERGE_TWO_MUST_LIVE"
"#;

    let mut kept = TestDir::new();
    kept.compile("merge.s", SOURCE, &[]);
    kept.compile("nonalloc.s", NONALLOC, &[]);
    let kept_exe = kept.link_ok(&[]);
    let kept_bytes = std::fs::read(kept_exe).unwrap();
    assert!(
        kept_bytes
            .windows(b"MERGE_UNIQUE_MUST_DIE".len())
            .any(|w| w == b"MERGE_UNIQUE_MUST_DIE")
    );

    let mut gcd = TestDir::new();
    gcd.compile("merge.s", SOURCE, &[]);
    gcd.compile("nonalloc.s", NONALLOC, &[]);
    let gcd_exe = gcd.link_ok(&["--gc-sections"]);
    assert_eq!(run(&gcd_exe).status.code(), Some(b'M' as i32));
    let gcd_bytes = std::fs::read(gcd_exe).unwrap();
    assert!(
        gcd_bytes
            .windows(b"MERGE_DUPLICATE_LIVES".len())
            .any(|w| w == b"MERGE_DUPLICATE_LIVES")
    );
    assert!(
        !gcd_bytes
            .windows(b"MERGE_UNIQUE_MUST_DIE".len())
            .any(|w| w == b"MERGE_UNIQUE_MUST_DIE")
    );
    for expected in [
        b"DEBUG_MERGE_ONE_MUST_LIVE".as_slice(),
        b"DEBUG_MERGE_TWO_MUST_LIVE".as_slice(),
    ] {
        assert!(
            gcd_bytes.windows(expected.len()).any(|w| w == expected),
            "GC dropped non-allocated merge fragment {}",
            String::from_utf8_lossy(expected)
        );
    }
}

#[test]
fn gc_sections_collects_fixed_size_merge_constants() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    assert!(bytes.windows(8).any(|w| w == 42u64.to_le_bytes()));
    assert!(
        !bytes
            .windows(8)
            .any(|w| w == 0x1122_3344_5566_7788u64.to_le_bytes())
    );
}

#[test]
fn gc_sections_glibc_static_still_runs() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if !glibc_static_available() {
        eprintln!("skipping: glibc static not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("g.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nint main(void){puts(\"gc ok\");return 4;}\n",
    )
    .unwrap();
    let exe = t.path("g.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-static", "-Wl,--gc-sections", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let res = run(&exe);
    assert_eq!(String::from_utf8_lossy(&res.stdout), "gc ok\n");
    assert_eq!(res.status.code(), Some(4));
}

#[test]
fn rodata_gets_its_own_readonly_segment_after_text() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // .rodata must land in a dedicated read-only PT_LOAD placed *after* the
    // executable segment — the conventional layout every production linker
    // emits. Merging it into the leading metadata segment (before .text) is
    // legal but makes valgrind/gdb reject the section mapping ("Can't make
    // sense of .rodata section mapping"), breaking tools and test suites.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("ro.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nconst char m[]=\"in-rodata\";\nint main(void){puts(m);return 0;}\n",
    )
    .unwrap();
    let exe = t.path("ro.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // Parse readelf -l: which LOAD segment (by index) holds .rodata and .text,
    // and each LOAD's flags.
    let l = Command::new(readelf())
        .args(["-lW"])
        .arg(&exe)
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&l.stdout);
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
    // The .rodata segment must be read-only (no W, no E). Read its flags from
    // the program-header table: LOAD lines in order; the Nth LOAD is segment
    // whose "Section to Segment" index equals its position. Simpler: assert the
    // .rodata segment carries neither .text (exec) nor .data (writable).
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
    if Command::new("valgrind")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // gcc -no-pie with bald as ld: PT_INTERP, DT_NEEDED, lazy PLT into the
    // real libc.so.6, COPY relocations (stdin/stderr/environ — including the
    // glibc alias set: __environ writes must land in our copy), GLOB_DAT,
    // and canonical PLT pointer identity.
    if !glibc_static_available() {
        eprintln!("skipping: glibc not installed");
        return;
    }
    let t = TestDir::new();
    let src = t.path("dyn.c");
    std::fs::write(
        &src,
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
    )
    .unwrap();
    let exe = t.path("dyn.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Regression: a -no-pie C++ link against the shared libstdc++. Here the
    // CIE references the personality routine (`__gxx_personality_v0`) with a
    // *direct* absolute relocation living inside .eh_frame — often the only
    // reference to it in the whole link. bald's relocation scanner skipped
    // .eh_frame wholesale, so the personality was never imported, got no
    // canonical PLT, and the field was written as 0. A null personality makes
    // the runtime unwinder run no landing pad, so every `catch` is silently
    // missed and the program std::terminate()s. The static and PIE paths hid
    // this (static resolves the personality directly; PIE routes it through a
    // local DW.ref stub whose reloc lives in an ordinary data section).
    if !glibc_static_available() {
        eprintln!("skipping: glibc/g++ not available");
        return;
    }
    let t = TestDir::new();
    let src = t.path("dexc.cpp");
    std::fs::write(
        &src,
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
    )
    .unwrap();
    let exe = t.path("dexc.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("g++")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-fno-pic", "-o"])
        .arg(&exe)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // -E / --export-dynamic: a plugin loaded with dlopen resolves an undefined
    // symbol back into the main executable. That only works if bald put the
    // executable's defined globals into .dynsym and hashed them into .gnu.hash
    // (which programs like lua and python rely on for their C-module systems).
    // The plugin .so is linked by the system toolchain so this isolates the
    // test to bald's exported-symbol tables in the host executable.
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
        return;
    }
    let t = TestDir::new();
    let plugin_src = t.path("plugin.c");
    std::fs::write(
        &plugin_src,
        r#"
#include <stdio.h>
extern int host_value(int x);   /* defined in the executable, found via -E */
int plugin_run(void) {
    int r = host_value(20);
    printf("plugin: host_value(20)=%d\n", r);
    return r;
}
"#,
    )
    .unwrap();
    let plugin_so = t.path("plugin.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&plugin_so)
        .arg(&plugin_src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let host_src = t.path("host.c");
    std::fs::write(
        &host_src,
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
    )
    .unwrap();
    let exe = t.path("host.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-Wl,-E", "-o"])
        .arg(&exe)
        .arg(&host_src)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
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
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A linker must reject corrupt input with a clean error, never a panic
    // (exit 101), a signal (SIGSEGV/SIGABRT — including an abort from a
    // multi-terabyte allocation driven by a bogus size field), or a hang.
    // These mutations target the fields a fuzzer found could drive bald out of
    // bounds: the symtab's first-global index (sh_info), a symbol's section
    // index, a relocation's symbol index, and section/symtab sizes.
    let mut t = TestDir::new();
    // A real object with symbols and relocations to corrupt.
    let obj = t.compile(
        "victim.c",
        "extern int ext(int);\nint data[4];\nint f(int x){ return ext(x) + data[x&3]; }\n",
        &["-O2", "-fno-pic"],
    );
    let good = std::fs::read(&obj).unwrap();
    assert_eq!(&good[..4], b"\x7fELF");

    // Deterministic set of single-field corruptions plus generic truncations.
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
    // Walk the section headers and blow up size/link/info/offset fields with
    // huge values — the ones that feed allocation and indexing.
    let e_shoff = u64::from_le_bytes(good[0x28..0x30].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(good[0x3a..0x3c].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(good[0x3c..0x3e].try_into().unwrap()) as usize;
    for si in 0..e_shnum {
        for (field, width) in [
            (0x18usize, 8usize),
            (0x20, 8),
            (0x28, 4),
            (0x2c, 4),
            (0x38, 8),
        ] {
            let mut m = good.clone();
            let at = e_shoff + si * e_shentsize + field;
            if at + width <= m.len() {
                for k in 0..width {
                    m[at + k] = 0xff;
                }
                variants.push(m);
            }
        }
    }

    let bdir = bald_as_ld(&t); // reuse the temp dir for outputs
    let _ = bdir;
    for (i, v) in variants.iter().enumerate() {
        let p = t.path(&format!("m{i}.o"));
        std::fs::write(&p, v).unwrap();
        // Exercise both a plain link and a `-shared` link. `-shared` tolerates
        // undefined symbols, so it carries a corrupt object past resolution and
        // into layout/write — the path where a bogus section size (e.g. an
        // sh_size of 0xffff_ffff_ffff_ffff) once overran the output image and
        // panicked in the slice split. A plain link stops earlier at the
        // undefined-symbol error, so it alone never reaches that code.
        for extra in [&[][..], &["-shared"][..]] {
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .arg("-o")
                .arg(t.path(&format!("m{i}.out")))
                .args(extra)
                .arg(&p)
                .output()
                .expect("run bald");
            // Must have exited normally (Some(code)) — not killed by a signal —
            // and not via a Rust panic (101). A clean rejection is a nonzero
            // error code; a valid-enough variant may also link successfully.
            let code = out.status.code();
            assert!(
                code.is_some() && code != Some(101),
                "bald crashed on malformed input variant {i} (args {extra:?}): status={:?}\nstderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn huge_section_size_is_rejected_without_crashing() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // Regression: a fuzzer found an object with a PROGBITS section whose
    // sh_size is 0xffff_ffff_ffff_ffff. Under `-shared` (which tolerates the
    // object's undefined symbols) that size flowed through layout — where the
    // output-image total wrapped back to a finite value — and then drove the
    // write-phase slice split with a job larger than the buffer, panicking in
    // `split_at_mut`. Parsing now rejects any content-bearing section that
    // extends past the file. This is the exact captured reproducer.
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
        let code = out.status.code();
        assert!(
            code.is_some() && code != Some(101),
            "bald crashed on huge-section object (args {extra:?}): status={:?}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn malformed_shared_object_is_rejected_without_crashing() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    // A corrupt shared object on the link line must be rejected cleanly, not
    // crash the DSO reader (its .dynamic/.dynsym/.gnu.version_d parsers index
    // string tables and version records by fields a malformed file controls).
    if !glibc_static_available() {
        eprintln!("skipping: glibc/gcc not available");
        return;
    }
    let t = TestDir::new();
    let libsrc = t.path("vd.c");
    std::fs::write(
        &libsrc,
        "int pub(int x){return x+1;}\nint priv(int x){return x*2;}\n",
    )
    .unwrap();
    let script = t.path("vd.map");
    std::fs::write(&script, "V_1 {\n global: pub;\n local: *;\n};\n").unwrap();
    let so = t.path("libvd.so");
    // Build a versioned DSO (verdef / .gnu.version_d) with the system linker.
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&so)
        .arg(&libsrc)
        .arg(format!("-Wl,--version-script={}", script.display()))
        .args(["-Wl,-soname,libvd.so"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let good = std::fs::read(&so).unwrap();

    // A user object that references the DSO, so the DSO is actually parsed.
    let usrc = t.path("u.c");
    std::fs::write(
        &usrc,
        "extern int pub(int);\nint main(void){return pub(1);}\n",
    )
    .unwrap();
    let uobj = t.path("u.o");
    Command::new("cc")
        .args(["-c", "-fpic", "-o"])
        .arg(&uobj)
        .arg(&usrc)
        .output()
        .unwrap();

    // Corrupt each section header's offset/size/link fields with huge values.
    let e_shoff = u64::from_le_bytes(good[0x28..0x30].try_into().unwrap()) as usize;
    let e_shentsize = u16::from_le_bytes(good[0x3a..0x3c].try_into().unwrap()) as usize;
    let e_shnum = u16::from_le_bytes(good[0x3c..0x3e].try_into().unwrap()) as usize;
    let mut variants: Vec<Vec<u8>> = vec![good[..good.len() / 2].to_vec()];
    for si in 0..e_shnum {
        for (field, width) in [(0x18usize, 8usize), (0x20, 8), (0x28, 4)] {
            let mut m = good.clone();
            let at = e_shoff + si * e_shentsize + field;
            if at + width <= m.len() {
                for k in 0..width {
                    m[at + k] = 0xff;
                }
                variants.push(m);
            }
        }
    }
    let bdir = bald_as_ld(&t);
    let _ = bdir;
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
        let code = out.status.code();
        assert!(
            code.is_some() && code != Some(101),
            "bald crashed on malformed DSO variant {i}: status={:?}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn elf_table_contract_violations_are_rejected() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }

    let mut t = TestDir::new();
    let consumer = t.obj(
        "table-contract-consumer.s",
        ".text\n.globl _start\n_start:\n call probe@PLT\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    let source = t.path("table-contract-provider.c");
    std::fs::write(&source, "int probe(void) { return 7; }\n").unwrap();
    let shared = t.path("libtable-contract.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-nostdlib", "-o"])
        .arg(&shared)
        .arg(&source)
        .arg("-Wl,-soname,libtable-contract.so")
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "cc failed:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let good = std::fs::read(&shared).unwrap();
    assert_eq!(&good[..4], b"\x7fELF");
    let u16_at = |data: &[u8], at: usize| u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
    let u32_at = |data: &[u8], at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let u64_at = |data: &[u8], at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    let put_u16 = |data: &mut [u8], at: usize, value: u16| {
        data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put_u32 = |data: &mut [u8], at: usize, value: u32| {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_u64 = |data: &mut [u8], at: usize, value: u64| {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };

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

    let good_link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-o"])
        .arg(t.path("table-contract-good.out"))
        .arg(&consumer)
        .arg(&shared)
        .output()
        .unwrap();
    assert!(
        good_link.status.success(),
        "valid control link failed:\n{}",
        String::from_utf8_lossy(&good_link.stderr)
    );

    for (index, (label, bytes, diagnostic)) in variants.iter().enumerate() {
        let path = t.path(&format!("table-contract-{index}.so"));
        std::fs::write(&path, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(&format!("table-contract-{index}.out")))
            .arg(&consumer)
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && out.status.code() != Some(101),
            "{label} was not cleanly rejected: status={:?}\nstderr={stderr}",
            out.status
        );
        assert!(
            stderr.contains(diagnostic),
            "{label} reported the wrong diagnostic:\n{stderr}"
        );
    }

    // The same ELF-header invariant applies to ordinary objects before any
    // section table is cast.
    let object_good = std::fs::read(&consumer).unwrap();
    for value in [0u16, 65] {
        let mut bad = object_good.clone();
        put_u16(&mut bad, 0x3a, value);
        let path = t.path(&format!("bad-object-shentsize-{value}.o"));
        std::fs::write(&path, bad).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(&format!("bad-object-shentsize-{value}.out")))
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains("section header entry size"),
            "object e_shentsize={value} was not rejected correctly:\n{stderr}"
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

    let mut bad = object_good.clone();
    bad[object_strtab_offset + object_strtab_size - 1] = b'x';
    object_variants.push((
        "object unterminated strtab",
        bad,
        "symbol string table must begin and end with a NUL byte",
    ));

    for (index, (label, bytes, diagnostic)) in object_variants.iter().enumerate() {
        let path = t.path(&format!("bad-object-string-{index}.o"));
        std::fs::write(&path, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(&format!("bad-object-string-{index}.out")))
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && out.status.code() != Some(101) && stderr.contains(diagnostic),
            "{label} was not cleanly rejected: status={:?}\nstderr={stderr}",
            out.status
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
    let bad_archive = t.path("libtable-contract-bad.a");
    std::fs::write(&bad_archive, archive_bytes).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-o"])
        .arg(t.path("bad-archive-shentsize.out"))
        .arg(&archive_caller)
        .arg(&bad_archive)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && out.status.code() != Some(101)
            && stderr.contains("section header entry size"),
        "archive-member e_shentsize was not rejected correctly: status={:?}\nstderr={stderr}",
        out.status
    );
}

#[test]
fn elf_version_graph_contract_violations_are_rejected() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }

    let mut t = TestDir::new();
    let consumer = t.obj(
        "version-graph-consumer.s",
        ".text\n.globl _start\n_start:\n call version_probe@PLT\n mov %eax,%edi\n mov $60,%eax\n syscall\n",
        &[],
    );
    std::fs::write(
        t.path("version-graph-provider.c"),
        "int version_probe(void) { return 11; }\n",
    )
    .unwrap();
    std::fs::write(
        t.path("version-graph.map"),
        "VERSION_1 { global: version_probe; local: *; };\n",
    )
    .unwrap();
    let shared = t.path("libversion-graph.so");
    let built = Command::new("cc")
        .args(["-shared", "-fPIC", "-nostdlib", "-o"])
        .arg(&shared)
        .arg(t.path("version-graph-provider.c"))
        .arg(format!(
            "-Wl,--version-script={}",
            t.path("version-graph.map").display()
        ))
        .arg("-Wl,-soname,libversion-graph.so")
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "cc failed:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let good = std::fs::read(&shared).unwrap();
    let u16_at = |data: &[u8], at: usize| u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
    let u32_at = |data: &[u8], at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let u64_at = |data: &[u8], at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    let put_u16 = |data: &mut [u8], at: usize, value: u16| {
        data[at..at + 2].copy_from_slice(&value.to_le_bytes());
    };
    let put_u32 = |data: &mut [u8], at: usize, value: u32| {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_u64 = |data: &mut [u8], at: usize, value: u64| {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    };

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

    let good_link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-o"])
        .arg(t.path("version-graph-good.out"))
        .arg(&consumer)
        .arg(&shared)
        .output()
        .unwrap();
    assert!(
        good_link.status.success(),
        "valid versioned control failed:\n{}",
        String::from_utf8_lossy(&good_link.stderr)
    );

    for (index, (label, bytes, diagnostic)) in variants.iter().enumerate() {
        let path = t.path(&format!("version-graph-{index}.so"));
        std::fs::write(&path, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(&format!("version-graph-{index}.out")))
            .arg(&consumer)
            .arg(&path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && out.status.code() != Some(101) && stderr.contains(diagnostic),
            "{label} was not cleanly rejected: status={:?}\nstderr={stderr}",
            out.status
        );
    }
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
.section .debug_str,"MS",@progbits,1
    .asciz "UNREFERENCED_DEBUG_MUST_SURVIVE"
"#
            ),
            &[],
        );
        let exe = t.link_ok(&["--gc-sections"]);
        assert_eq!(run(&exe).status.code(), Some(b'A' as i32));
        let bytes = std::fs::read(exe).unwrap();
        let occurrences =
            |needle: &[u8]| bytes.windows(needle.len()).filter(|w| *w == needle).count();
        assert_eq!(occurrences(live.as_bytes()), 1);
        assert_eq!(occurrences(dead.as_bytes()), 0);
        assert_eq!(occurrences(named.as_bytes()), 1);
        assert_eq!(occurrences(b"UNREFERENCED_DEBUG_MUST_SURVIVE"), 1);
    }
}
