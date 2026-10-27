//! `R_X86_64_GOT32` (a GOT slot's offset from `_GLOBAL_OFFSET_TABLE_`) and
//! `R_X86_64_SIZE32`/`SIZE64` (a symbol's size), run and compared with GNU
//! ld and lld. A size the link cannot know — a shared library's symbol, or
//! a library's preemptible export — becomes a dynamic record of the same
//! type in both reference linkers, which the loader fills.

use super::*;
use bald_test_support_lld::fuse_ld_lld;

/// The library: `dsovar` for the program to size, and `libobj`, which the
/// program interposes with a bigger definition the library's own SIZE
/// references must then see.
const LIB: &str = "
.data
.globl dsovar
.type dsovar,@object
.size dsovar, 24
dsovar: .zero 24
.globl libobj
.type libobj,@object
.size libobj, 8
libobj: .zero 8
sz64: .quad libobj@SIZE
sz32: .long libobj@SIZE+1
.text
.globl lib_size64, lib_size32
lib_size64: movq sz64(%rip), %rax
ret
lib_size32: movl sz32(%rip), %eax
ret
";

/// The program's references. With `DSO` defined they include the library's
/// symbols; without, the object links statically.
const MAIN: &str = "
.data
.globl exe_obj
.type exe_obj,@object
.size exe_obj, 40
exe_obj: .zero 40
.comm common_obj, 20, 8
.globl sizes32, sizes64
sizes32:
.long exe_obj@SIZE, exe_obj@SIZE-1, other_obj@SIZE, common_obj@SIZE
.ifdef DSO
.long dsovar@SIZE, dsovar@SIZE+2
.endif
sizes64:
.quad exe_obj@SIZE+100
.ifdef DSO
.quad dsovar@SIZE-4
.globl libobj
.type libobj,@object
.size libobj, 32
libobj: .zero 32
.endif
.text
.globl got_exe
got_exe:
leaq _GLOBAL_OFFSET_TABLE_(%rip), %rcx
movq exe_obj@GOT(%rcx), %rax
ret
.ifdef DSO
.globl got_dso
got_dso:
leaq _GLOBAL_OFFSET_TABLE_(%rip), %rcx
movq dsovar@GOT(%rcx), %rax
ret
.endif
";

const OTHER: &str = "
.data
.globl other_obj
.type other_obj,@object
.size other_obj, 12
other_obj: .zero 12
";

const CHECK: &str = r#"
#include <stdio.h>
extern int sizes32[];
extern long sizes64[];
extern char exe_obj[];
void *got_exe(void);
#ifdef DSO
extern char dsovar[];
void *got_dso(void);
long lib_size64(void);
int lib_size32(void);
#endif
int main(void) {
    printf("%d %d %d %d %ld %d", sizes32[0], sizes32[1], sizes32[2], sizes32[3],
           sizes64[0], got_exe() == exe_obj);
#ifdef DSO
    printf(" %d %d %ld %ld %d %d", sizes32[4], sizes32[5], sizes64[1], lib_size64(),
           lib_size32(), got_dso() == dsovar);
#endif
    printf("\n");
    return 0;
}
"#;

/// The linkers to compare: bald, the system's GNU ld, and the reference lld.
fn linkers(t: &TestDir) -> Vec<(&'static str, Vec<String>)> {
    vec![
        ("bald", vec![format!("-B{}", bald_as_ld(t).display())]),
        ("GNU ld", vec!["-fuse-ld=bfd".to_string()]),
        ("lld", fuse_ld_lld().to_vec()),
    ]
}

#[test]
fn size_and_got32_relocations_run_against_a_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let lib_object = t.obj("lib.s", LIB, &[]);
    let lib = t.path("libsz.so");
    output_ok(
        Command::new(bald_executable())
            .args(["-shared", "-soname", "libsz.so", "-o"])
            .arg(&lib)
            .arg(&lib_object),
        "bald -shared",
    );
    let main = t.obj("main.s", MAIN, &["-Wa,--defsym,DSO=1"]);
    let other = t.obj("other.s", OTHER, &[]);
    std::fs::write(t.path("check.c"), CHECK).unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    for (name, flags) in linkers(&t) {
        for mode in ["-no-pie", "-pie"] {
            let exe = t.path("check");
            output_ok(
                Command::new("gcc")
                    .args(&flags)
                    .args([mode, "-DDSO", "-o"])
                    .arg(&exe)
                    .arg(t.path("check.c"))
                    .arg(&main)
                    .arg(&other)
                    .arg(&lib)
                    .arg(format!("-Wl,-rpath,{dir}")),
                &format!("{name} {mode} link"),
            );
            let ran = run(&exe);
            assert!(ran.status.success(), "{name} {mode}: {ran:?}");
            assert_eq!(
                String::from_utf8_lossy(&ran.stdout),
                "40 39 12 20 140 1 24 26 20 32 33 1\n",
                "{name} {mode}"
            );
        }
    }
}

#[test]
fn size_and_got32_relocations_run_in_a_static_executable() {
    if !elf_x86_64_host() || !glibc_static_available() {
        eprintln!("skipping: no x86-64 host or static glibc");
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.s", MAIN, &[]);
    let other = t.obj("other.s", OTHER, &[]);
    std::fs::write(t.path("check.c"), CHECK).unwrap();
    for (name, flags) in linkers(&t) {
        let exe = t.path("check");
        output_ok(
            Command::new("gcc")
                .args(&flags)
                .args(["-static", "-o"])
                .arg(&exe)
                .arg(t.path("check.c"))
                .arg(&main)
                .arg(&other),
            &format!("{name} static link"),
        );
        let ran = run(&exe);
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout),
            "40 39 12 20 140 1\n",
            "{name}"
        );
    }
}

/// The dynamic records bald writes for sizes it cannot know match lld's
/// and GNU ld's: SIZE32/SIZE64 against the symbol with the addend, no copy
/// relocation for data only sized or reached through the GOT, and a zero
/// in the field.
#[test]
fn unknown_sizes_become_dynamic_size_relocations() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let lib_object = t.obj("lib.s", LIB, &[]);
    let lib = t.path("libsz.so");
    output_ok(
        Command::new(bald_executable())
            .args(["-shared", "-o"])
            .arg(&lib)
            .arg(&lib_object),
        "bald -shared",
    );
    // The library's own references to its preemptible export.
    let records = readelf_ok(&["-rW"], &lib);
    let lines = |records: &str, kind: &str| -> Vec<String> {
        records
            .lines()
            .filter(|line| line.contains(kind))
            .map(|line| {
                line.split_whitespace()
                    .skip(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    };
    let libobj = format!("{:016x}", sym_value(&lib, "libobj"));
    assert_eq!(
        lines(&records, "R_X86_64_SIZE"),
        [
            format!("R_X86_64_SIZE64 {libobj} libobj + 0"),
            format!("R_X86_64_SIZE32 {libobj} libobj + 1"),
        ],
        "{records}"
    );
    let main = t.obj("main.s", MAIN, &["-Wa,--defsym,DSO=1"]);
    let other = t.obj("other.s", OTHER, &[]);
    for mode in ["-no-pie", "-pie", "-shared"] {
        let out = t.path("out");
        output_ok(
            Command::new(bald_executable())
                .args([mode, "-e", "got_exe", "-o"])
                .arg(&out)
                .arg(&main)
                .arg(&other)
                .arg(&lib),
            mode,
        );
        let records = readelf_ok(&["-rW"], &out);
        assert!(!records.contains("R_X86_64_COPY"), "{mode}: {records}");
        let dso: Vec<String> = lines(&records, "R_X86_64_SIZE")
            .into_iter()
            .filter(|line| line.contains("dsovar"))
            .collect();
        assert_eq!(
            dso,
            [
                "R_X86_64_SIZE32 0000000000000000 dsovar + 0",
                "R_X86_64_SIZE32 0000000000000000 dsovar + 2",
                "R_X86_64_SIZE64 0000000000000000 dsovar - 4",
            ],
            "{mode}: {records}"
        );
        // The program's own sizes are constants except in a library, where
        // its exports are preemptible.
        let own = lines(&records, "R_X86_64_SIZE")
            .iter()
            .filter(|line| line.contains("exe_obj"))
            .count();
        assert_eq!(
            own,
            if mode == "-shared" { 3 } else { 0 },
            "{mode}: {records}"
        );
        let words = read_symbol(&out, "sizes32", 24);
        let expected: [u32; 6] = if mode == "-shared" {
            [0, 0, 0, 0, 0, 0]
        } else {
            [40, 39, 12, 20, 0, 0]
        };
        let found: Vec<u32> = words
            .chunks(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(found, expected, "{mode}");
    }
}

/// SIZE32 uses unsigned GNU bounds and signed LLD bounds.
#[test]
fn size32_bounds_follow_the_driver_personality() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let fits = t.obj(
        "fits.s",
        ".data\n.globl zero\n.type zero,@object\n.size zero, 0\nzero: .byte 0\n\
         .long zero@SIZE-1\n.long zero@SIZE-0x80000000\n.globl _start\n_start:\n",
        &[],
    );
    let big = t.obj(
        "big.s",
        ".data\n.globl big\n.type big,@object\n.size big, 0x80000000\nbig: .byte 0\n\
         .long big@SIZE\n.globl _start\n_start:\n",
        &[],
    );
    let lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_executable(), &lld).unwrap();
    for (linker, signed) in [(bald_executable(), false), (lld, true)] {
        for (object, accepted) in [(&fits, signed), (&big, !signed)] {
            let out = Command::new(&linker)
                .arg("-o")
                .arg(t.path("out"))
                .arg(object)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                out.status.success(),
                accepted,
                "{linker:?} {object:?}: {stderr}"
            );
            if !accepted {
                assert!(
                    stderr.contains("out of range for R_X86_64_SIZE32"),
                    "{stderr}"
                );
            }
        }
    }
}

fn sym_value(image: &Path, name: &str) -> u64 {
    bald_test_support_base::elf_tools::sym_addr(image, name)
}

fn read_symbol(image: &Path, name: &str, len: usize) -> Vec<u8> {
    let at = sym_value(image, name);
    bald_test_support_base::elf_tools::read_at_va(image, at, len)
}
