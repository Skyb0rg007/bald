#![cfg(target_os = "linux")]
use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::TestDir;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// GNU as (`--32` etc. in `extra`), so GNU-only directives are available.
fn gas(dir: &Path, extra: &[&str], name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("as").args(extra).arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn llvm_mc(dir: &Path, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, format!("{source}\n.section .note.GNU-stack,\"\",@progbits\n")).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "x86_64-linux-gnu"])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn archive(dir: &Path, name: &str, members: &[&Path]) -> PathBuf {
    let path = dir.join(name);
    let out = Command::new("ar").arg("rc").arg(&path).args(members).output().unwrap();
    assert!(out.status.success(), "ar: {}", String::from_utf8_lossy(&out.stderr));
    path
}

fn link(dir: &Path, personality: &str, args: &[&str]) -> Output {
    Command::new(bald_as(dir, personality)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, personality: &str, args: &[&str]) {
    let out = link(dir, personality, args);
    assert!(out.status.success(), "bald as {personality} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// `(type, bind, vis)` of the `.symtab` (or `.dynsym`, `dynamic`) entry named `name`.
fn symbol(image: &Path, dynamic: bool, name: &str) -> Option<(String, String, String)> {
    let table = if dynamic { "--dyn-syms" } else { "-s" };
    let text = readelf(&["-W", table], image);
    let mut in_table = false;
    for line in text.lines() {
        if line.starts_with("Symbol table") {
            in_table = dynamic == line.contains(".dynsym");
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if in_table && fields.len() >= 8 && fields[7] == name {
            return Some((fields[3].to_string(), fields[4].to_string(), fields[5].to_string()));
        }
    }
    None
}

/// Section names in section-header order.
fn section_names(image: &Path) -> Vec<String> {
    readelf(&["-S", "-W"], image)
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?;
            let rest = rest.split_once(']')?.1;
            Some(rest.split_whitespace().next()?.to_string())
        })
        .collect()
}

/// `sh_flags` of the section named `name` (from `readelf -t`).
fn section_flags(image: &Path, name: &str) -> u64 {
    let text = readelf(&["-t", "-W"], image);
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim_start().strip_prefix('[').and_then(|rest| rest.split_once(']')).map(|(_, n)| n.trim())
            == Some(name)
        {
            for flags in lines.by_ref() {
                if let Some(hex) = flags.trim_start().strip_prefix('[') {
                    return u64::from_str_radix(hex.split(']').next().unwrap(), 16).unwrap();
                }
            }
        }
    }
    panic!("no section {name}:\n{text}");
}

const START: &str = ".text\n.globl _start\n_start: ret\n";

/// LLD 23's `addDependentLibrary` tries a `.deplibs` specifier
/// first as `-lNAME` on the search path (`searchLibraryBaseName`), then as an
/// exact file name in a `-L` directory, and only then as a path. LLD 18 and
/// 23 both pick `L/libfoo.a` over `L/foo` (and over `./foo`).
#[test]
fn a34_elfin_01_lld_deplibs_search_library_name_before_exact_file() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    std::fs::create_dir_all(t.join("L")).unwrap();
    let fa = gas(&t, &[], "fa", ".text\n.globl fa\nfa: ret\n");
    let fb = gas(&t, &[], "fb", ".text\n.globl fb\nfb: ret\n");
    archive(&t, "L/libfoo.a", &[&fa]);
    archive(&t, "L/foo", &[&fb]);
    llvm_mc(
        &t,
        "m",
        ".section \".deplibs\",\"MS\",@llvm_dependent_libraries,1\n.asciz \"foo\"\n\
         .text\n.globl _start\n_start: call fa\nret\n",
    );
    linked(&t, "ld.lld", &["-LL", "m.o", "-o", "m.out"]);
}

/// LLD 23 has no `.gnu.warning.SYM` semantics: the section is an
/// ordinary non-allocated input and is copied to the output (here
/// `.gnu.warning.wf` beside `.gnu.warning`), as it is in `-r`.
#[test]
fn a34_elfin_02_lld_keeps_non_alloc_gnu_warning_symbol_section() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(
        &t,
        &[],
        "w",
        ".section .gnu.warning.wf,\"\",@progbits\n.string \"wf is dangerous\"\n\
         .section .gnu.warning,\"\",@progbits\n.string \"this object is bad\"\n.text\n.globl wf\nwf: ret\n",
    );
    gas(&t, &[], "wm", ".text\n.globl _start\n_start: call wf\nret\n");
    linked(&t, "ld.lld", &["wm.o", "w.o", "-o", "w.out"]);
    let names = section_names(&t.join("w.out"));
    assert!(names.iter().any(|n| n == ".gnu.warning"), "{names:?}");
    assert!(names.iter().any(|n| n == ".gnu.warning.wf"), "LLD 23 keeps .gnu.warning.wf: {names:?}");
}

/// LLD 23 `reportDuplicate` returns early for any `Defined`
/// named `__x86.get_pc_thunk.bx` (glibc < 2.32 crti.o defines it in a
/// `.gnu.linkonce.t` section), on every machine and whatever sections hold
/// the definitions. Two plain `.text` definitions (i386 or x86-64), or an
/// x86-64 COMDAT copy beside the linkonce one, link with LLD 23; other
/// names (`__x86.get_pc_thunk.cx`) are duplicates.
#[test]
fn a34_elfin_03_lld_accepts_any_duplicate_get_pc_thunk_bx() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    let thunk = |name: &str, extra: &[&str], reg: &str, body: &str| {
        gas(
            &t,
            extra,
            name,
            &format!(
                ".text\n.globl __x86.get_pc_thunk.bx\n.hidden __x86.get_pc_thunk.bx\n\
                 __x86.get_pc_thunk.bx: mov (%{reg}sp),%{reg}bx\n{body}ret\n"
            ),
        )
    };
    thunk("a64", &[], "r", "");
    thunk("b64", &[], "r", "nop\n");
    thunk("a32", &["--32"], "e", "");
    thunk("b32", &["--32"], "e", "nop\n");
    gas(
        &t,
        &[],
        "c64",
        ".section .gnu.linkonce.t.__x86.get_pc_thunk.bx,\"ax\",@progbits\n.globl __x86.get_pc_thunk.bx\n\
         .hidden __x86.get_pc_thunk.bx\n__x86.get_pc_thunk.bx: mov (%rsp),%rbx\nret\n",
    );
    gas(
        &t,
        &[],
        "d64",
        ".section .text.__x86.get_pc_thunk.bx,\"axG\",@progbits,__x86.get_pc_thunk.bx,comdat\n\
         .globl __x86.get_pc_thunk.bx\n.hidden __x86.get_pc_thunk.bx\n\
         __x86.get_pc_thunk.bx: mov (%rsp),%rbx\nnop\nret\n",
    );
    let mut failures = Vec::new();
    for args in [
        &["-e", "0", "a64.o", "b64.o", "-o", "x64.out"][..],
        &["-m", "elf_i386", "-e", "0", "a32.o", "b32.o", "-o", "x32.out"],
        &["-e", "0", "d64.o", "c64.o", "-o", "y64.out"],
    ] {
        let out = link(&t, "ld.lld", args);
        if !out.status.success() {
            failures.push(format!("{args:?}: {}", String::from_utf8_lossy(&out.stderr)));
        }
    }
    assert!(failures.is_empty(), "LLD 23 links all of these:\n{}", failures.join("\n"));
}

/// GNU ld forces a hidden/internal definition local only when it
/// would otherwise be dynamic (`bfd_elf_link_record_dynamic_symbol`: every
/// definition in a shared library, `-E`), or when a version script localizes
/// it, and then "turns off visibility on local symbol" (`elf_link_output_
/// extsym`). In an executable that does not export it, it stays GLOBAL with
/// its visibility. GNU 2.42 and 2.44: exe `GLOBAL HIDDEN hd`, `GLOBAL
/// INTERNAL id`; `-shared` `LOCAL DEFAULT hd`, `LOCAL DEFAULT id`; a
/// protected definition localized by `local: *` is `LOCAL DEFAULT pd`.
/// (gcc programs: GNU writes `GLOBAL HIDDEN __dso_handle`, `_init`, `_fini`.)
#[test]
fn a34_elfin_04_gnu_symtab_binding_and_visibility_of_hidden_definitions() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(
        &t,
        &[],
        "hv",
        ".data\n.globl hd\n.hidden hd\nhd: .quad 1\n.globl pd\n.protected pd\npd: .quad 2\n\
         .globl id\n.internal id\nid: .quad 3\n.text\n.globl _start\n_start: ret\n",
    );
    std::fs::write(t.join("lv.map"), "{ global: _start; local: *; };\n").unwrap();
    linked(&t, "ld", &["hv.o", "-o", "hv.exe"]);
    linked(&t, "ld", &["-shared", "hv.o", "-o", "hv.so"]);
    linked(&t, "ld", &["-shared", "--version-script", "lv.map", "hv.o", "-o", "hvl.so"]);
    let got = |image: &str, name: &str| {
        let (_, bind, vis) = symbol(&t.join(image), false, name).unwrap();
        format!("{image} {bind} {vis} {name}")
    };
    let actual =
        [got("hv.exe", "hd"), got("hv.exe", "id"), got("hv.so", "hd"), got("hv.so", "id"), got("hvl.so", "pd")];
    let expected = [
        "hv.exe GLOBAL HIDDEN hd",
        "hv.exe GLOBAL INTERNAL id",
        "hv.so LOCAL DEFAULT hd",
        "hv.so LOCAL DEFAULT id",
        "hvl.so LOCAL DEFAULT pd",
    ];
    assert_eq!(actual, expected);
}

/// An STT_COMMON input symbol (`as --elf-stt-common=yes`) keeps
/// its type where the symbol stays common: GNU ld 2.44 `-r` without
/// `-z [no]common` leaves the input's type ("unchanged"; bald honours only
/// the explicit `-z common`), and LLD 23 copies the input type into the
/// final `.symtab`/`.dynsym` (`COMMON GLOBAL ... cc` at its `.bss` address)
/// and the `-r` symbol table.
#[test]
fn a34_elfin_05_stt_common_input_type_is_kept() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(&t, &["--elf-stt-common=yes"], "c", &format!(".comm cc,8,8\n{START}"));
    assert_eq!(symbol(&t.join("c.o"), false, "cc").unwrap().0, "COMMON", "input must be STT_COMMON");
    linked(&t, "ld", &["-r", "c.o", "-o", "gnur.o"]);
    linked(&t, "ld.lld", &["-r", "c.o", "-o", "lldr.o"]);
    linked(&t, "ld.lld", &["c.o", "-o", "lld.exe"]);
    linked(&t, "ld.lld", &["-shared", "c.o", "-o", "lld.so"]);
    let actual = [
        ("gnu -r", symbol(&t.join("gnur.o"), false, "cc").unwrap().0),
        ("lld -r", symbol(&t.join("lldr.o"), false, "cc").unwrap().0),
        ("lld exe", symbol(&t.join("lld.exe"), false, "cc").unwrap().0),
        ("lld so dynsym", symbol(&t.join("lld.so"), true, "cc").unwrap().0),
    ];
    let expected = ["gnu -r", "lld -r", "lld exe", "lld so dynsym"].map(|what| (what, "COMMON".to_string()));
    assert_eq!(actual, expected);
}

/// GNU's `_bfd_elf_section_already_linked` never treats a
/// COMDAT group member as a `.gnu.linkonce.` section ("Don't put group
/// member sections on our list of already linked sections"); only the group
/// signature counts. GNU 2.44 links a lone group `bar` whose member is named
/// `.gnu.linkonce.t.bar`, and keeps the first of it and a later plain
/// `.gnu.linkonce.t.bar`.
#[test]
fn a34_elfin_07_gnu_comdat_member_named_linkonce_is_kept() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(
        &t,
        &[],
        "c4",
        ".section .gnu.linkonce.t.bar,\"axG\",@progbits,bar,comdat\n.globl bar\nbar: mov $4,%eax\nret\n\
         .text\n.globl _start\n_start: call bar\n",
    );
    gas(&t, &[], "c3", ".section .gnu.linkonce.t.bar,\"ax\",@progbits\n.globl bar\nbar: mov $3,%eax\nret\n");
    linked(&t, "ld", &["-e", "0", "c4.o", "-o", "c4.out"]);
    linked(&t, "ld", &["-e", "0", "c4.o", "c3.o", "-o", "c43.out"]);
}

/// LLD 23 `OutputSection::commitSection` ORs every input's
/// `sh_flags` into the output (only SHF_ARM_PURECODE is ANDed), so
/// SHF_GNU_RETAIN (0x200000) and other OS-specific bits (0x400000) reach the
/// output headers: `.text` 0x200006, `.data` 0x200003, `.rodata` 0x400002.
#[test]
fn a34_elfin_08_lld_output_flags_keep_os_specific_input_bits() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(
        &t,
        &[],
        "rt",
        &format!(
            ".section .text.keep,\"axR\",@progbits\nret\n.section .data.r,\"awR\",@progbits\n.quad 1\n{START}\
             .section .rodata.os,\"a0x400000\",@progbits\n.quad 2\n"
        ),
    );
    linked(&t, "ld.lld", &["rt.o", "-o", "rt.out"]);
    let image = t.join("rt.out");
    let actual = [
        (".text", section_flags(&image, ".text")),
        (".data", section_flags(&image, ".data")),
        (".rodata", section_flags(&image, ".rodata")),
    ];
    assert_eq!(actual, [(".text", 0x200006), (".data", 0x200003), (".rodata", 0x400002)]);
}

/// GNU ld (2.42, 2.44) `elf_link_input_bfd` reports a reference
/// to an SHF_EXCLUDE section as "`.exc' referenced in section `.data' of
/// ex.o: defined in discarded section `.exc' of ex.o": a section symbol is
/// named after its section and both sections carry their file.
#[test]
fn a34_elfin_09_gnu_excluded_section_reference_names_the_section_symbol() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(&t, &[], "ex", &format!(".section .exc,\"ae\",@progbits\nexl: .quad 5\n.data\n.quad exl\n{START}"));
    let out = link(&t, "ld", &["ex.o", "-o", "ex.out"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("`.exc' referenced in section `.data' of ex.o: defined in discarded section `.exc' of ex.o"),
        "{stderr}"
    );
}

/// LLD 23 `handleNonPreemptibleIfunc` turns an address-taken
/// non-preemptible IFUNC into a canonical `FUNC` at its `.iplt` entry with
/// `st_size` 0 (`0 FUNC GLOBAL ... f` in a non-PIE, PIE and when a version
/// script localizes it).
#[test]
fn a34_elfin_14_lld_canonical_ifunc_symbol_has_size_zero() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(
        &t,
        &[],
        "if",
        ".text\nimpl: mov $42,%eax\nret\n.size impl,.-impl\n.type res,@function\nres: lea impl(%rip),%rax\nret\nnop\nnop\nnop\nnop\n\
         .size res,.-res\n.globl f\n.type f,@gnu_indirect_function\n.set f,res\n.globl g\n.type g,@function\n\
         g: jmp f@PLT\n.size g,.-g\n.data\n.globl fp\nfp: .quad f\n.text\n.globl _start\n_start: call g\nmov fp(%rip),%rax\nret\n",
    );
    let mut sizes = Vec::new();
    for (image, args) in [("e", &["if.o", "-o", "e"][..]), ("p", &["-pie", "if.o", "-o", "p"])] {
        linked(&t, "ld.lld", args);
        let text = readelf(&["-s", "-W"], &t.join(image));
        let f: Vec<String> = text
            .lines()
            .filter(|line| line.split_whitespace().nth(7) == Some("f"))
            .map(|line| line.split_whitespace().skip(2).take(2).collect::<Vec<_>>().join(" "))
            .collect();
        sizes.push((image, f));
    }
    assert_eq!(sizes, [("e", vec!["0 FUNC".to_string()]), ("p", vec!["0 FUNC".to_string()])]);
}

/// GNU ld (2.42, 2.44) `elf_i386_convert_load_reloc` rewrites a
/// GOT32X `movl abs@GOT(%ebx), %eax` of a non-preemptible SHN_ABS symbol to
/// `mov $abs, %eax` (`c7 c0 34 12 00 00`) in every output; only a symbol
/// that moves with the image becomes `lea sym@GOTOFF(%ebx)`. LLD 23 keeps
/// the GOT load. A GOTOFF `lea` of an absolute symbol is relative to the load
/// address, so a PIE loaded anywhere but 0 computes the wrong value.
#[test]
fn a34_elfin_15_gnu_i386_pie_got32x_of_absolute_symbol_is_not_gotoff() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(&t, &["--32"], "abs", ".globl ab\nab = 0x1234\n");
    gas(
        &t,
        &["--32", "-mrelax-relocations=yes"],
        "m",
        ".text\n.globl _start\n_start: call 1f\n1: pop %ebx\naddl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx\n\
         movl ab@GOT(%ebx), %eax\nret\n",
    );
    linked(&t, "ld", &["-m", "elf_i386", "-pie", "m.o", "abs.o", "-o", "m.pie"]);
    let out = Command::new("objdump").arg("-d").arg(t.join("m.pie")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let load = text
        .split("<_start>:")
        .nth(1)
        .and_then(|body| body.lines().find(|line| line.contains("%eax")))
        .expect("no load of %eax")
        .split('\t')
        .nth(1)
        .unwrap_or("")
        .trim()
        .to_string();
    assert_eq!(load, "c7 c0 34 12 00 00", "{text}");
    gas(&t, &["--32"], "hidden", ".globl ab\n.hidden ab\nab = 0x1234\n");
    linked(&t, "ld", &["-m", "elf_i386", "-shared", "m.o", "hidden.o", "-o", "m.so"]);
    let out = Command::new("objdump").arg("-d").arg(t.join("m.so")).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("c7 c0 34 12 00 00"), "hidden SHN_ABS must be immediate");
}

/// GNU ld (2.42, 2.44) `-z dynamic-undefined-weak` exports every
/// undefined weak reference of a dynamic executable, including one only a
/// data word names: non-PIE `.quad w` puts `w` in `.dynsym` beside the PLT
/// (`wc`) and GOT (`wg`) weak references. (GNU also leaves an
/// `R_X86_64_NONE` for the word.)
#[test]
fn a34_elfin_16_gnu_dynamic_undefined_weak_exports_data_only_weak() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(&t, &[], "dso", ".text\n.globl x\nx: ret\n");
    linked(&t, "ld", &["-shared", "dso.o", "-o", "libdso.so"]);
    gas(
        &t,
        &[],
        "a",
        ".weak w\n.weak wc\n.weak wg\n.data\n.quad w\n.text\n.globl _start\n_start: call wc@PLT\n\
         movq wg@GOTPCREL(%rip),%rax\nret\n",
    );
    linked(&t, "ld", &["-z", "dynamic-undefined-weak", "a.o", "libdso.so", "-o", "a.out"]);
    let image = t.join("a.out");
    let names: Vec<&str> = ["w", "wc", "wg"].into_iter().filter(|name| symbol(&image, true, name).is_some()).collect();
    assert_eq!(names, ["w", "wc", "wg"]);
    linked(&t, "ld", &["--gc-sections", "-z", "dynamic-undefined-weak", "a.o", "libdso.so", "-o", "dead.out"]);
    assert!(symbol(&t.join("dead.out"), true, "w").is_none(), "collected data must not publish its weak reference");
    gas(
        &t,
        &[],
        "live",
        ".weak w, wc, wg\n.data\nlive_slot: .quad w\n.text\n.globl _start\n\
        _start: lea live_slot(%rip),%rcx\ncall wc@PLT\nmovq wg@GOTPCREL(%rip),%rax\nret\n",
    );
    linked(&t, "ld", &["--gc-sections", "-z", "dynamic-undefined-weak", "live.o", "libdso.so", "-o", "live.out"]);
    assert!(symbol(&t.join("live.out"), true, "w").is_some(), "live data retains the explicitly requested weak export");
    gas(
        &t,
        &[],
        "waived",
        ".weak unreferenced\n.data\nslot: .quad missing\n.text\n.globl _start\n_start: lea slot(%rip),%rax\nret\n",
    );
    for gc in [false, true] {
        let mut args = vec![
            "-z",
            "dynamic-undefined-weak",
            "--unresolved-symbols=ignore-all",
            "waived.o",
            "libdso.so",
            "-o",
            "waived.out",
        ];
        if gc {
            args.push("--gc-sections");
        }
        linked(&t, "ld", &args);
        assert!(symbol(&t.join("waived.out"), true, "missing").is_none(), "a waived strong reference is not weak");
    }
}

/// Common size/alignment merge independently of the first declaration's type;
/// explicit GNU -z controls override that type, unlike an unspecified option.
#[test]
fn a34_elfin_05_common_type_order_and_explicit_overrides() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(&t, &["--elf-stt-common=yes"], "typed", ".comm cc,8,8\n");
    gas(&t, &[], "plain", ".comm cc,16,16\n");
    for personality in ["ld", "ld.lld"] {
        for (first, second, expected) in [("typed.o", "plain.o", "COMMON"), ("plain.o", "typed.o", "OBJECT")] {
            linked(&t, personality, &["-r", first, second, "-o", "out.o"]);
            assert_eq!(symbol(&t.join("out.o"), false, "cc").unwrap().0, expected);
        }
    }
    for (input, options, expected) in [
        ("typed.o", &["-z", "nocommon"][..], "OBJECT"),
        ("plain.o", &["-z", "common"][..], "COMMON"),
        ("typed.o", &["-z", "common", "-z", "nocommon"][..], "OBJECT"),
        ("plain.o", &["-z", "nocommon", "-z", "common"][..], "COMMON"),
    ] {
        let mut args = vec!["-r", input, "-o", "out.o"];
        args.extend_from_slice(options);
        linked(&t, "ld", &args);
        assert_eq!(symbol(&t.join("out.o"), false, "cc").unwrap().0, expected);
    }
}

/// Non-dynamic GNU executables retain hidden globals even with -E; dynamic
/// PIE -E and shared output force local binding and clear ELF visibility.
#[test]
fn a34_elfin_04_gnu_hidden_export_modes() {
    let scratch = TestDir::new();
    let t = scratch.dir.path().to_path_buf();
    gas(&t, &[], "hidden", &format!(".data\n.globl hd\n.hidden hd\nhd: .quad 1\n{START}"));
    gas(&t, &[], "provider", ".data\n.globl external\nexternal: .quad 1\n");
    linked(&t, "ld", &["-shared", "provider.o", "-o", "provider.so"]);
    for (options, standalone, with_provider) in [
        (&[][..], ("GLOBAL", "HIDDEN"), ("GLOBAL", "HIDDEN")),
        (&["-E"][..], ("GLOBAL", "HIDDEN"), ("LOCAL", "DEFAULT")),
        (&["-pie"][..], ("GLOBAL", "HIDDEN"), ("GLOBAL", "HIDDEN")),
        (&["-pie", "-E"][..], ("LOCAL", "DEFAULT"), ("LOCAL", "DEFAULT")),
        (&["-shared"][..], ("LOCAL", "DEFAULT"), ("LOCAL", "DEFAULT")),
    ] {
        for (provider, expected) in [(false, standalone), (true, with_provider)] {
            let mut args = vec!["hidden.o", "-o", "out"];
            args.extend_from_slice(options);
            if provider {
                args.push("provider.so");
            }
            linked(&t, "ld", &args);
            let (_, bind, visibility) = symbol(&t.join("out"), false, "hd").unwrap();
            assert_eq!((bind.as_str(), visibility.as_str()), expected, "{options:?}, provider={provider}");
        }
    }
}
