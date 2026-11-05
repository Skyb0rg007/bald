#![cfg(target_os = "linux")]
//! Round-14 linker-script fuzzing of hosted dynamic programs and shared
//! libraries: GNU ld 2.44's own `ld --verbose` scripts (`-pie`, `-shared`,
//! `-z now`, `-z separate-code`) mutated the way projects edit them, linked
//! by gcc through bald's GNU personality. Expected behaviour is GNU ld 2.44's.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use std::path::PathBuf;
use std::process::Command;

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

/// A directory holding bald as `ld`, for `gcc -B` (GNU personality).
fn driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-bin");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld")).expect("symlink bald");
    }
    dir
}

fn gcc_ok(t: &TestDir, bald: bool, args: &[&str]) {
    let mut command = Command::new("gcc");
    command.env("BALD_CACHE", "0").current_dir(t.path(""));
    if bald {
        command.arg(format!("-B{}/", driver_dir(t).display()));
    }
    let out = command.args(args).output().expect("run gcc");
    assert!(out.status.success(), "gcc {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn write(t: &TestDir, name: &str, text: &str) {
    std::fs::write(t.path(name), text).unwrap();
}

/// GNU ld 2.44's `ld --verbose -shared` script for x86-64, reduced to the
/// statements a small C library uses, with the `.rela.plt` statement folded
/// into `.rela.dyn` (its `*(.rela.plt)` pattern listed after the others), as
/// scripts derived from the default often do.
const FOLDED_PLT_SCRIPT: &str = "SECTIONS
{
  . = SIZEOF_HEADERS;
  .gnu.hash : { *(.gnu.hash) }
  .dynsym : { *(.dynsym) }
  .dynstr : { *(.dynstr) }
  .gnu.version : { *(.gnu.version) }
  .gnu.version_r : { *(.gnu.version_r) }
  .rela.dyn :
    {
      *(.rela.data .rela.data.*)
      *(.rela.got)
      *(.rela.plt)
    }
  . = ALIGN(0x1000);
  .init : { KEEP (*(SORT_NONE(.init))) }
  .plt : { *(.plt) }
  .text : { *(.text .text.*) }
  .fini : { KEEP (*(SORT_NONE(.fini))) }
  . = ALIGN(0x1000);
  .rodata : { *(.rodata .rodata.*) }
  .eh_frame : { KEEP (*(.eh_frame)) }
  . = ALIGN(0x1000);
  .init_array : { KEEP (*(.init_array)) }
  .fini_array : { KEEP (*(.fini_array)) }
  .dynamic : { *(.dynamic) }
  .got : { *(.got) }
  .got.plt : { *(.got.plt) }
  .data : { *(.data .data.*) }
  .bss : { *(.bss .bss.*) }
}
";

/// Severity: runtime. Input: real-script:GNU ld 2.44 `ld --verbose -shared`
/// (and `-pie`) with `*(.rela.plt)` folded into the `.rela.dyn` statement
/// after the default `*(.rela.data ...)`/`*(.rela.got)` patterns.
///
/// GNU ld keeps every non-PLT dynamic relocation of the merged output
/// section in one run before the PLT relocations, so `DT_RELA`/`DT_RELASZ`
/// cover all of them and `DT_JMPREL` names the tail (here 8 RELATIVE/
/// GLOB_DAT entries, then the JUMP_SLOT). bald writes the dynamic
/// relocations whose input name no pattern of the statement matches (those
/// against `.init_array`/`.fini_array`, i.e. `.rela.init_array`) *after*
/// the PLT part, while `DT_RELASZ` still counts them from the section start:
/// the RELA window ends inside the JUMP_SLOTs and the constructor/destructor
/// pointers are never relocated. Every library or PIE with a constructor
/// linked through such a script segfaults at load (C and C++, x86-64 and
/// AArch64; found by the round-14 script fuzzer on the full default
/// scripts).
#[test]
fn gnu_folded_rela_plt_keeps_init_array_relocations_inside_dt_rela() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    write(&t, "lib.ld", FOLDED_PLT_SCRIPT);
    write(
        &t,
        "lib.c",
        "#include <stdio.h>\n\
         static int ready;\n\
         static void init(void) { ready = 42; }\n\
         __attribute__((section(\".init_array\"), used)) static void (*const init_p)(void) = init;\n\
         int lib_value(void) { printf(\"lib called\\n\"); return ready; }\n",
    );
    write(
        &t,
        "main.c",
        "#include <stdio.h>\nint lib_value(void);\nint main(void) { printf(\"value %d\\n\", lib_value()); return 0; }\n",
    );
    gcc_ok(&t, false, &["-O2", "-fPIC", "-c", "lib.c", "-o", "lib.o"]);
    gcc_ok(&t, true, &["-shared", "lib.o", "-Wl,-T,lib.ld", "-o", "liblv.so"]);
    gcc_ok(&t, false, &["main.c", "-L.", "-llv", "-o", "main"]);
    let out = Command::new(t.path("main")).env("LD_LIBRARY_PATH", t.path("")).output().expect("run main");
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout) == "lib called\nvalue 42\n",
        "a library whose script folds .rela.plt into .rela.dyn must load and run its constructor \
         (GNU ld 2.44: `lib called / value 42`); got {:?} stdout {:?} stderr {:?}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Severity: wrong-output. Input: real-script:glibc `shlib.lds` style
/// `PROVIDE(__start_SEC = .); SEC : { *(SEC) } PROVIDE(__stop_SEC = .);`
/// (as generated by glibc's `Makerules` for `__libc_atexit` and friends).
///
/// GNU ld's protected `__start_`/`__stop_` markers (`-z
/// start-stop-visibility=protected`) are only for symbols the linker defines
/// itself; a symbol a script assigns (`ldscript_def`, also via `PROVIDE`) is
/// an ordinary default-visibility definition, so GNU ld 2.44 exports
/// `__start_foo_set`/`__stop_foo_set` from a `-shared` link as `GLOBAL
/// DEFAULT`, whether the `PROVIDE` sits outside the identifier-named output
/// section or inside an output section of another name. bald gives the
/// `PROVIDE`d markers `STV_PROTECTED` in `.dynsym` and `.symtab` (plain
/// `sym = .;` assignments stay default, and the ld.lld personality matches
/// LLD's default). Consumers of the dynamic symbol table (interposition,
/// ABI checkers) see a different symbol.
#[test]
fn gnu_provided_start_stop_markers_keep_default_visibility() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    write(
        &t,
        "set.c",
        "struct ent { int v; };\n\
         static const struct ent a __attribute__((used, section(\"foo_set\"))) = {1};\n\
         static const struct ent b __attribute__((used, section(\"foo_set\"))) = {2};\n\
         extern const struct ent __start_foo_set[], __stop_foo_set[];\n\
         int sum(void) { int s = 0; for (const struct ent *e = __start_foo_set; e < __stop_foo_set; e++) s += e->v; return s; }\n",
    );
    write(
        &t,
        "set.ld",
        "SECTIONS {\n  PROVIDE(__start_foo_set = .);\n  foo_set : { KEEP(*(foo_set)) }\n  PROVIDE(__stop_foo_set = .);\n}\nINSERT AFTER .data;\n",
    );
    gcc_ok(&t, false, &["-O2", "-fPIC", "-c", "set.c", "-o", "set.o"]);
    let ld = driver_dir(&t).join("ld");
    let out = Command::new(&ld)
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .args(["-shared", "set.o", "-T", "set.ld", "-o", "libset.so"])
        .output()
        .expect("run bald");
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let dynsym = Command::new("readelf").args(["-W", "--dyn-syms"]).arg(t.path("libset.so")).output().unwrap();
    let dynsym = String::from_utf8_lossy(&dynsym.stdout);
    let markers: Vec<&str> = dynsym.lines().filter(|l| l.contains("_foo_set")).collect();
    assert_eq!(markers.len(), 2, "both markers are exported: {dynsym}");
    assert!(
        markers.iter().all(|l| l.split_whitespace().nth(5) == Some("DEFAULT")),
        "PROVIDEd __start_/__stop_ markers are script definitions with default visibility \
         (GNU ld 2.44: GLOBAL DEFAULT); bald: {markers:#?}"
    );
}

/// A directory holding bald as `ld.lld`, for `gcc -fuse-ld=lld -B`.
fn lld_driver_dir(t: &TestDir) -> PathBuf {
    let dir = t.path("bald-lld");
    if !dir.exists() {
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(bald_executable(), dir.join("ld.lld")).expect("symlink bald");
    }
    dir
}

/// Severity: runtime. Input: real-script:GNU ld 2.44 `ld --verbose -pie -z
/// now` (reduced to its RELRO skeleton) used with ld.lld and `-z
/// max-page-size=0x10000` (AArch64's LLD default; also common for x86-64
/// distributions that want 64 KiB-page compatibility).
///
/// LLD treats `DATA_SEGMENT_RELRO_END` as "align to the next max page" but
/// ends PT_GNU_RELRO at the common page size and pads the RW PT_LOAD with
/// `.relro_padding` up to that boundary (RELRO and LOAD both end at
/// 0x11000), so every page ld.so `mprotect`s is mapped. bald's PT_GNU_RELRO
/// runs to the next max-page boundary (memsz 0x10000, to 0x20000) while the
/// RW PT_LOAD still ends after `.got` (memsz 0x260): the kernel maps only
/// the first 4 KiB page of that segment, ld.so's `mprotect` over the 60 KiB
/// hole fails with ENOMEM and every such PIE refuses to start ("cannot
/// apply additional memory protection after relocation"). With 4 KiB max
/// pages the overhang is harmless, which is why the default x86-64 link
/// hides it.
#[test]
fn lld_data_segment_relro_end_with_64k_pages_keeps_relro_inside_the_load() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    write(
        &t,
        "pie.ld",
        "SECTIONS\n{\n  . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;\n\
         . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n\
         .got            : { *(.got.plt) *(.igot.plt) *(.got) *(.igot) }\n\
         . = DATA_SEGMENT_RELRO_END (0, .);\n\
         .data           :\n  {\n    *(.data .data.* .gnu.linkonce.d.*)\n    SORT(CONSTRUCTORS)\n  }\n}\n",
    );
    write(
        &t,
        "hello.c",
        "#include <stdio.h>\nint counter = 5;\nconst char *const names[] = {\"a\", \"b\"};\n\
         int main(void) { printf(\"%s %d\\n\", names[1], ++counter); return 0; }\n",
    );
    gcc_ok(&t, false, &["-O2", "-fPIC", "-c", "hello.c", "-o", "hello.o"]);
    let mut link = Command::new("gcc");
    link.env("BALD_CACHE", "0").current_dir(t.path(""));
    link.arg(format!("-B{}/", lld_driver_dir(&t).display())).arg("-fuse-ld=lld");
    link.args(["-pie", "hello.o", "-Wl,-T,pie.ld", "-Wl,-z,now", "-Wl,-z,max-page-size=0x10000", "-o", "hello"]);
    let out = link.output().expect("run gcc");
    assert!(out.status.success(), "link: {}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(t.path("hello")).output().expect("run hello");
    assert!(
        run.status.success() && String::from_utf8_lossy(&run.stdout) == "b 6\n",
        "the PIE must start (LLD 23: RELRO and the RW LOAD both end at the common page, `b 6`); \
         got {:?} stdout {:?} stderr {:?}",
        run.status,
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

fn symbol(image: &std::path::Path, name: &str) -> u64 {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| u64::from_str_radix(f[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing"))
}

/// Severity: wrong-output. Input: compiler-generated (a C registration
/// table `__attribute__((section("hooks")))`, an orphan writable section)
/// with a realistic INSERT fragment
/// `SECTIONS { .mytab : { *(.mytab) } } INSERT AFTER .data;`.
///
/// GNU ld places the orphan `hooks` right after the `.data` statement it
/// attaches to, ahead of the inserted `.mytab`, so the default script's
/// following `_edata = .;` and `__bss_start = .;` still come after every
/// initialized data section (`.data`, `hooks`, `.mytab`, then `_edata` =
/// `__bss_start` = `.bss`). bald puts `hooks` after `.mytab` *and after
/// those assignments*: `_edata` and `__bss_start` equal the start of
/// `hooks`, so the initialized table lies inside `[__bss_start, _end)` and
/// outside `[.., _edata)`. A startup routine or GC that clears or scans
/// those bounds zeroes or skips the table. Without the INSERT fragment bald
/// places the orphan before `_edata` like GNU ld.
#[test]
fn gnu_orphan_data_beside_insert_after_data_stays_before_edata() {
    if !(cfg!(target_arch = "x86_64") && ["as", "nm"].iter().all(|t| have(t))) {
        eprintln!("skipping: needs an x86-64 host with as and nm");
        return;
    }
    let t = TestDir::new();
    write(
        &t,
        "o.s",
        ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n\
         .section hooks,\"aw\"\n.globl hook_tab\nhook_tab: .quad 2\n.globl hook_end\nhook_end:\n\
         .section .mytab,\"aw\"\n.quad 3\n.bss\n.zero 8\n",
    );
    write(&t, "f.ld", "SECTIONS { .mytab : { *(.mytab) } } INSERT AFTER .data;\n");
    let out = Command::new("as").current_dir(t.path("")).args(["o.s", "-o", "o.o"]).output().expect("run as");
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .args(["o.o", "-T", "f.ld", "-o", "image"])
        .output()
        .expect("run bald");
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let image = t.path("image");
    let (edata, bss_start, hook_end) =
        (symbol(&image, "_edata"), symbol(&image, "__bss_start"), symbol(&image, "hook_end"));
    assert!(
        edata >= hook_end && bss_start >= hook_end,
        "the orphan `hooks` table (ends {hook_end:#x}) must lie before _edata ({edata:#x}) and \
         __bss_start ({bss_start:#x}) as with GNU ld 2.44 (`.data hooks .mytab`, _edata = __bss_start = end)"
    );
}

/// Severity: runtime. Input: real-script:GNU ld 2.44 `ld --verbose -pie`
/// RELRO skeleton with a one-page gap after `.tbss` (`. = . + 0x1000;`, a
/// guard/reserve edit), linking a C program whose only TLS is `.tbss`.
///
/// GNU ld starts PT_GNU_RELRO at the first RELRO section that occupies
/// memory: `.tbss` takes no address space, so the segment begins at
/// `.data.rel.ro` (0x2000, the RW PT_LOAD's start; GNU even adds an empty
/// LOAD for the `.tbss` page). bald starts PT_GNU_RELRO at `.tbss`'s
/// address (0x1000) with memsz 0x2000, a page that no PT_LOAD maps, so
/// ld.so's `mprotect` fails and the program refuses to start ("cannot
/// apply additional memory protection after relocation"). A smaller gap
/// (`. += 0x40;`) keeps the overhang inside a mapped page and only shows
/// as a PT_GNU_RELRO/PT_TLS outside every LOAD.
#[test]
fn gnu_relro_does_not_start_at_an_unmapped_tbss_page() {
    if !x86_64_tools() {
        return;
    }
    let t = TestDir::new();
    write(
        &t,
        "pie.ld",
        "SECTIONS\n{\n  . = SEGMENT_START(\"text-segment\", 0) + SIZEOF_HEADERS;\n\
         .text : { *(.text .text.*) }\n  .rodata : { *(.rodata .rodata.*) }\n\
         . = DATA_SEGMENT_ALIGN (CONSTANT (MAXPAGESIZE), CONSTANT (COMMONPAGESIZE));\n\
         .tdata : { *(.tdata .tdata.*) }\n  .tbss : { *(.tbss .tbss.*) }\n  . = . + 0x1000;\n\
         .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) }\n  .dynamic : { *(.dynamic) }\n\
         .got : { *(.got) *(.igot) }\n\
         . = DATA_SEGMENT_RELRO_END (SIZEOF (.got.plt) >= 24 ? 24 : 0, .);\n\
         .got.plt : { *(.got.plt) *(.igot.plt) }\n  .data : { *(.data .data.*) }\n\
         .bss : { *(.bss .bss.*) }\n  . = DATA_SEGMENT_END (.);\n}\n",
    );
    write(
        &t,
        "tls.c",
        "#include <stdio.h>\n__thread int counter;\nint x = 3;\nint *const ptr = &x;\n\
         int main(void) { counter += *ptr; printf(\"%d\\n\", counter); return 0; }\n",
    );
    gcc_ok(&t, false, &["-O2", "-fPIC", "-c", "tls.c", "-o", "tls.o"]);
    gcc_ok(&t, true, &["tls.o", "-Wl,-T,pie.ld", "-o", "tls"]);
    let run = Command::new(t.path("tls")).output().expect("run tls");
    assert!(
        run.status.success() && String::from_utf8_lossy(&run.stdout) == "3\n",
        "the PIE must start (GNU ld 2.44: PT_GNU_RELRO begins at .data.rel.ro, prints 3); got {:?} stderr {:?}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
}
