#![cfg(target_os = "linux")]
//! Round-11 audit of GNU-personality linker scripts used by hosted userland
//! and toolchains (glibc's own build scripts, GNU's default scripts copied
//! into `-T`), driven the way gcc drives bald (`gcc -B<dir with ld>`).
//! Expected behaviour is GNU ld 2.44's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn x86_64_tools() -> bool {
    let ok = cfg!(target_arch = "x86_64") && ["gcc", "readelf"].iter().all(|t| have(t));
    if !ok {
        eprintln!("skipping: needs an x86-64 host with gcc and readelf");
    }
    ok
}

/// A directory holding bald as `ld`, for `gcc -B`.
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

fn gcc(t: &TestDir, args: &[&str]) -> Output {
    Command::new("gcc")
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .arg(format!("-B{}/", driver_dir(t).display()))
        .args(args)
        .output()
        .expect("run gcc")
}

fn gcc_ok(t: &TestDir, args: &[&str]) {
    let out = gcc(t, args);
    assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().expect("run readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `(name, address, size)` of every section.
fn sections(image: &Path) -> Vec<(String, u64, u64)> {
    readelf(&["-SW"], image)
        .lines()
        .filter_map(|l| {
            let rest = l.trim_start().strip_prefix('[')?;
            let f: Vec<&str> = rest.split_once(']')?.1.split_whitespace().collect();
            if f.len() < 6 {
                return None;
            }
            let addr = u64::from_str_radix(f[2], 16).ok()?;
            Some((f[0].to_string(), addr, u64::from_str_radix(f[4], 16).ok()?))
        })
        .collect()
}

/// GNU ld 2.44's `ld --verbose -z nocombreloc` script for x86-64, reduced
/// to the statements a C program uses (the per-section `.rela.*` run is
/// verbatim). The same layout ships as `ldscripts/elf_x86_64.x`.
const NOCOMBRELOC_SCRIPT: &str = r#"SECTIONS
{
  PROVIDE (__executable_start = SEGMENT_START("text-segment", 0x400000));
  . = SEGMENT_START("text-segment", 0x400000) + SIZEOF_HEADERS;
  .interp         : { *(.interp) }
  .hash           : { *(.hash) }
  .gnu.hash       : { *(.gnu.hash) }
  .dynsym         : { *(.dynsym) }
  .dynstr         : { *(.dynstr) }
  .gnu.version    : { *(.gnu.version) }
  .gnu.version_r  : { *(.gnu.version_r) }
  .rela.init      : { *(.rela.init) }
  .rela.text      : { *(.rela.text .rela.text.* .rela.gnu.linkonce.t.*) }
  .rela.fini      : { *(.rela.fini) }
  .rela.rodata    : { *(.rela.rodata .rela.rodata.* .rela.gnu.linkonce.r.*) }
  .rela.data.rel.ro   : { *(.rela.data.rel.ro .rela.data.rel.ro.* .rela.gnu.linkonce.d.rel.ro.*) }
  .rela.data      : { *(.rela.data .rela.data.* .rela.gnu.linkonce.d.*) }
  .rela.tdata	  : { *(.rela.tdata .rela.tdata.* .rela.gnu.linkonce.td.*) }
  .rela.tbss	  : { *(.rela.tbss .rela.tbss.* .rela.gnu.linkonce.tb.*) }
  .rela.ctors     : { *(.rela.ctors) }
  .rela.dtors     : { *(.rela.dtors) }
  .rela.got       : { *(.rela.got) }
  .rela.bss       : { *(.rela.bss .rela.bss.* .rela.gnu.linkonce.b.*) }
  .rela.ifunc     : { *(.rela.ifunc) }
  .rela.plt       :
    {
      *(.rela.plt)
      PROVIDE_HIDDEN (__rela_iplt_start = .);
      *(.rela.iplt)
      PROVIDE_HIDDEN (__rela_iplt_end = .);
    }
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .init           : { KEEP (*(SORT_NONE(.init))) }
  .plt            : { *(.plt) *(.iplt) }
  .plt.got        : { *(.plt.got) }
  .plt.sec        : { *(.plt.sec) }
  .text           : { *(.text .stub .text.* .gnu.linkonce.t.*) }
  .fini           : { KEEP (*(SORT_NONE(.fini))) }
  . = ALIGN(CONSTANT (MAXPAGESIZE));
  .rodata         : { *(.rodata .rodata.* .gnu.linkonce.r.*) }
  .eh_frame_hdr   : { *(.eh_frame_hdr) }
  .eh_frame       : ONLY_IF_RO { KEEP (*(.eh_frame)) }
  . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));
  .init_array     : { KEEP (*(SORT_BY_INIT_PRIORITY(.init_array.*))) KEEP (*(.init_array)) }
  .fini_array     : { KEEP (*(SORT_BY_INIT_PRIORITY(.fini_array.*))) KEEP (*(.fini_array)) }
  .data.rel.ro    : { *(.data.rel.ro.local*) *(.data.rel.ro .data.rel.ro.*) }
  .dynamic        : { *(.dynamic) }
  .got            : { *(.got) *(.igot) }
  . = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);
  .got.plt        : { *(.got.plt) *(.igot.plt) }
  .data           : { *(.data .data.* .gnu.linkonce.d.*) }
  _edata = .; PROVIDE (edata = .);
  __bss_start = .;
  .bss            : { *(.dynbss) *(.bss .bss.* .gnu.linkonce.b.*) *(COMMON) }
  _end = .; PROVIDE (end = .);
  . = DATA_SEGMENT_END (.);
  /DISCARD/ : { *(.note.GNU-stack) *(.gnu_debuglink) *(.gnu.lto_*) }
}
"#;

/// Severity: runtime. Input: real-script:GNU ld 2.44 `ld --verbose -z
/// nocombreloc` (the `ldscripts/elf_x86_64.x`/`.xd`/`.xs`/`.xe` family),
/// compiler-generated objects.
///
/// GNU's non-combreloc default scripts give the dynamic relocations one
/// output section per kind (`.rela.data`, `.rela.got`, `.rela.bss`, ...)
/// and place them all before `.rela.plt`, so `DT_RELA`/`DT_RELASZ` span one
/// contiguous run and `DT_JMPREL` follows it. bald puts the dynamic
/// relocations for `.data` words in the script's `.rela.data` but the GOT
/// (`GLOB_DAT`) and copy relocations in an orphan `.rela.dyn` placed after
/// `.rela.plt`; `DT_RELA` starts at `.rela.data` and `DT_RELASZ` is their
/// total size, so ld.so applies `.rela.data`, then the head of `.rela.plt`,
/// and never the tail of `.rela.dyn`. Here `stdout`'s and
/// `__libc_start_main`'s GOT slots stay zero and the program crashes
/// (GNU ld: prints both lines). Seen identically for `-pie` and `-shared`
/// with GNU's `-z nocombreloc` scripts (every C++ program with exceptions
/// crashes: `DW.ref.__gxx_personality_v0` gives a `.rela.data` entry), and
/// on AArch64 and RISC-V with their 2.44 scripts.
#[test]
fn gnu_nocombreloc_script_keeps_dynamic_relocations_in_one_run() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    std::fs::write(t.path("nocombreloc.x"), NOCOMBRELOC_SCRIPT).unwrap();
    std::fs::write(
        t.path("p.c"),
        "#include <stdio.h>\nint (*say)(const char *) = puts;\n\
         int main(void) { say(\"via pointer\"); fprintf(stdout, \"stdout ok\\n\"); return 0; }\n",
    )
    .unwrap();
    gcc_ok(&t, &["-O1", "-fPIC", "-c", "p.c", "-o", "p.o"]);
    gcc_ok(&t, &["-no-pie", "-Wl,-z,nocombreloc", "-Wl,-T,nocombreloc.x", "p.o", "-o", "p"]);

    let image = t.path("p");
    let run = Command::new(&image).output().expect("run program");
    let relocs: Vec<_> = sections(&image).into_iter().filter(|(n, _, _)| n.starts_with(".rela")).collect();
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "via pointer\nstdout ok\n",
        "program linked with GNU's -z nocombreloc script failed ({:?}); relocation sections {relocs:x?}\n{}",
        run.status,
        readelf(&["-dW"], &image)
    );
}

/// glibc's `Makerules` rule for `shlib.lds` (glibc 2.34 onwards): the
/// linker's own `--verbose -shared` script with glibc's sections spliced in
/// after the line that collects `.jcr`, so that they land in the RELRO
/// region.
fn glibc_shlib_lds(verbose: &str) -> String {
    let mut inside = false;
    let mut script = String::new();
    for line in verbose.lines() {
        if line.starts_with("==========") {
            inside = !inside;
            continue;
        }
        if !inside {
            continue;
        }
        // s/^.*\.hash[ \t]*:.*$/  .note.ABI-tag : { *(.note.ABI-tag) } &/
        let hash = line.find(".hash").is_some_and(|at| line[at + 5..].trim_start_matches([' ', '\t']).starts_with(':'));
        if hash {
            script.push_str("  .note.ABI-tag : { *(.note.ABI-tag) } ");
        }
        script.push_str(line);
        script.push('\n');
        if line.contains("*(.jcr)") {
            script.push_str(
                " PROVIDE(__start___libc_subfreeres = .);\n __libc_subfreeres : { *(__libc_subfreeres) }\n \
                 PROVIDE(__stop___libc_subfreeres = .);\n PROVIDE(__start___libc_IO_vtables = .);\n \
                 __libc_IO_vtables : { *(__libc_IO_vtables) }\n PROVIDE(__stop___libc_IO_vtables = .);\n \
                 PROVIDE(__start___libc_atexit = .);\n __libc_atexit : { *(__libc_atexit) }\n \
                 PROVIDE(__stop___libc_atexit = .);\n /DISCARD/ : { *(.gnu.glibc-stub.*) }\n",
            );
        }
    }
    assert!(script.contains("SECTIONS"), "no script in --verbose output:\n{verbose}");
    script
}

/// Severity: wrong-output. Input: real-project:glibc (`Makerules`
/// `shlib.lds` recipe, which builds libc.so), compiler-generated objects.
///
/// glibc builds libc.so with a script made from the linker's own
/// `gcc -shared -Wl,--verbose` output, edited with sed: after the line that
/// collects `*(.jcr)` (GNU's `.jcr : { KEEP (*(.jcr)) }`, inside the RELRO
/// region between `.dynamic`'s predecessors) it adds `__libc_IO_vtables`,
/// `__libc_atexit` and `__libc_subfreeres` output sections, so that the
/// libio vtables and the atexit hook are write-protected after relocation;
/// glibc's `tst-relro-libc` test checks that `_IO_file_jumps` and friends
/// lie in PT_GNU_RELRO. With GNU ld 2.44 the sections land inside
/// PT_GNU_RELRO. bald's `--verbose` script has no `*(.jcr)` line (nor the
/// `*(.dynbss)` line older glibc keyed `__libc_freeres_ptrs` on), so the
/// edit adds nothing, the sections become writable orphans after `.data`,
/// and a libc.so built with bald keeps its FILE vtables and atexit hook
/// writable for the life of the process. The same script also folds
/// `.rela.plt` into `.rela.dyn` (`.rela.dyn : { *(.rela.*) }`), so
/// `DT_JMPREL` no longer starts a section, which glibc's `check-localplt`
/// reports as "DT_JMPREL does not match any section's address"; bald's own
/// default link and GNU's script both keep a separate `.rela.plt`.
#[test]
fn glibc_shlib_lds_from_verbose_keeps_libio_vtables_in_relro() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    let verbose = Command::new(driver_dir(&t).join("ld"))
        .env("BALD_CACHE", "0")
        .args(["-shared", "-O1", "-z", "relro", "--verbose"])
        .output()
        .expect("run bald --verbose");
    std::fs::write(t.path("shlib.lds"), glibc_shlib_lds(&String::from_utf8_lossy(&verbose.stdout))).unwrap();
    std::fs::write(
        t.path("libio.c"),
        "#include <stdio.h>\n\
         struct jump { void (*f)(void); const char *n; };\n\
         static void f1(void) { puts(\"vt1\"); }\n\
         __attribute__((section(\"__libc_IO_vtables\"), used)) const struct jump file_jumps = { f1, \"file\" };\n\
         static void flush(void) { puts(\"flush\"); }\n\
         __attribute__((section(\"__libc_atexit\"), used)) static void (*const atexit_hook)(void) = flush;\n\
         void run(void) { file_jumps.f(); atexit_hook(); }\n",
    )
    .unwrap();
    gcc_ok(&t, &["-O1", "-fPIC", "-c", "libio.c", "-o", "libio.os"]);
    gcc_ok(&t, &["-shared", "-nostartfiles", "-Wl,-z,relro", "-Wl,-T,shlib.lds", "libio.os", "-o", "libc.so"]);

    let image = t.path("libc.so");
    let phdrs = readelf(&["-lW"], &image);
    let relro = phdrs
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO"))
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (hex(f[2]), hex(f[2]) + hex(f[5]))
        })
        .unwrap_or_else(|| panic!("no PT_GNU_RELRO:\n{phdrs}"));
    let all = sections(&image);
    for name in ["__libc_IO_vtables", "__libc_atexit"] {
        let (_, addr, size) =
            all.iter().find(|(n, _, _)| n == name).unwrap_or_else(|| panic!("no {name} section: {all:x?}")).clone();
        assert!(
            relro.0 <= addr && addr + size <= relro.1,
            "{name} [{addr:#x}, {:#x}) lies outside PT_GNU_RELRO [{:#x}, {:#x}) in a libc.so linked with glibc's \
             shlib.lds made from bald's --verbose script; sections {all:x?}",
            addr + size,
            relro.0,
            relro.1
        );
    }
    let dynamic = readelf(&["-dW"], &image);
    let jmprel = dynamic.lines().find(|l| l.contains("(JMPREL)")).map(|l| hex(l.split_whitespace().nth(2).unwrap()));
    if let Some(jmprel) = jmprel {
        assert!(
            all.iter().any(|(_, addr, _)| *addr == jmprel),
            "DT_JMPREL {jmprel:#x} does not start a section (glibc check-localplt fails): {all:x?}"
        );
    }
}
