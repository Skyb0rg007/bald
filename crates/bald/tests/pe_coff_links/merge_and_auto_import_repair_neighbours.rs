#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld", "lld-link", "i686-w64-mingw32-ld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn write(&self, name: &str, text: &str) -> String {
        std::fs::write(self.path(name), text).unwrap();
        name.to_owned()
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        self.write(&format!("{name}.s"), source);
        let obj = format!("{name}.o");
        let out = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj])
            .current_dir(&self.dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
        obj
    }

    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn ok(&self, flavor: &str, args: &[&str]) -> String {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn tool(&self, tool: &str, args: &[&str]) -> String {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// `(name, address, flags)` of every section, in header order.
    fn sections(&self, image: &str) -> Vec<(String, u64, String)> {
        self.tool("llvm-readelf", &["-SW", image])
            .lines()
            .filter_map(|line| {
                let rest = line.trim_start().strip_prefix('[')?;
                let (index, rest) = rest.split_once(']')?;
                index.trim().parse::<u32>().ok()?;
                let f: Vec<&str> = rest.split_whitespace().collect();
                if f.len() < 9 || f[1] == "NULL" {
                    return None;
                }
                let flags = if f.len() >= 10 { f[6].to_owned() } else { String::new() };
                Some((f[0].to_owned(), u64::from_str_radix(f[2], 16).ok()?, flags))
            })
            .collect()
    }

    fn symbol_value(&self, image: &str, name: &str) -> Option<u64> {
        self.tool("llvm-nm", &[image]).lines().find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| u64::from_str_radix(f[0], 16).unwrap())
        })
    }

    /// `(offset, type name)` of every row of every relocation section
    /// (GNU readelf: llvm-readelf has no names for the unaligned types).
    fn relocations(&self, image: &str) -> Vec<(u64, String)> {
        self.tool("readelf", &["-rW", image])
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let offset = u64::from_str_radix(f.first()?, 16).ok()?;
                u64::from_str_radix(f.get(1)?, 16).ok()?;
                Some((offset, (*f.get(2)?).to_owned()))
            })
            .collect()
    }
}

/// LLD 23 (`Writer::mergeSections`: `from->name = toName`) keeps `.text`,
/// renamed, as the code section: `/merge:.text=.code` gives `.code` first,
/// SizeOfCode 512 and BaseOfCode 0x1000 (likewise `/merge:.text=mycode
/// /merge:mycode=zz`: `zz` first, SizeOfCode 1024).
#[test]
fn lld_link_merge_renaming_text_keeps_it_the_code_section() {
    if !have("llvm-mc") || !have("llvm-readobj") {
        return;
    }
    let case = Case::new();
    case.write(
        "code.s",
        "\t.text\n\t.globl entry\nentry:\n\tmovl $7, %eax\n\tretq\n\t.section mycode,\"xr\"\n\t.globl other\nother:\n\
         \t.fill 600,1,0x90\n\tretq\n\t.section .rdata,\"dr\"\n\t.long 5\n\t.data\n\t.long 3\n",
    );
    case.tool("llvm-mc", &["-filetype=obj", "-triple", "x86_64-pc-windows-msvc", "code.s", "-o", "code.obj"]);
    case.ok(
        "lld-link",
        &["/out:a.exe", "/entry:entry", "/subsystem:console", "/nodefaultlib", "code.obj", "/merge:.text=.code"],
    );
    let headers = case.tool("llvm-readobj", &["--file-headers", "--sections", "a.exe"]);
    let field = |key: &str| {
        headers.lines().find_map(|line| line.trim().strip_prefix(key).map(|v| v.trim().to_owned())).unwrap_or_default()
    };
    let names: Vec<&str> = headers.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).collect();
    assert_eq!(names.first().map(|n| n.split_whitespace().next().unwrap()), Some(".code"), "LLD 23: {names:?}");
    assert_eq!(field("SizeOfCode:"), "512", "LLD 23 counts the renamed .text");
    assert_eq!(field("BaseOfCode:"), "0x1000", "LLD 23");
}

/// GNU ld 2.44 inserts the fragment into its default script's `.text`
/// statement, so `ld a.o --section-ordering-file o.t` with `o.t` = `.text : {
/// *(.text.slow_fn) }` keeps `.text .data .bss` (LOADs `R`, `R E`, `RW`) and
/// `slow_fn` first in `.text`.
#[test]
fn gnu_section_ordering_fragment_keeps_text_ahead_of_writable_data() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".section .text.slow_fn,\"ax\",@progbits\n.globl slow_fn\nslow_fn: ret\n\
         .section .text._start,\"ax\",@progbits\n.globl _start\n_start: call slow_fn\n\
         .data\n.long 1\n.bss\n.zero 4\n",
    );
    case.write("o.t", ".text : { *(.text.slow_fn) }\n");
    case.ok("ld", &[&obj, "--section-ordering-file", "o.t", "-o", "out"]);
    let order: Vec<String> = case.sections("out").into_iter().map(|(name, ..)| name).collect();
    let alloc: Vec<&str> =
        order.iter().map(String::as_str).filter(|n| [".text", ".data", ".bss"].contains(n)).collect();
    assert_eq!(alloc, [".text", ".data", ".bss"], "GNU ld 2.44 keeps the default order: {order:?}");
    assert_eq!(case.symbol_value("out", "slow_fn"), case.sections("out").iter().find(|s| s.0 == ".text").map(|s| s.1));
}

#[test]
fn gnu_pe_auto_import_fixup_descriptors_precede_the_null_descriptor() {
    if !have("llvm-mc") || !have("llvm-readobj") {
        return;
    }
    let case = Case::new();
    let dll = case.asm(
        "i686-w64-mingw32",
        "dll",
        "\t.text\n\t.globl _DllMainCRTStartup@12\n_DllMainCRTStartup@12:\n\tmovl $1, %eax\n\tretl $12\n\
         \t.data\n\t.globl _counter\n_counter:\n\t.long 42\n",
    );
    let user = case.asm(
        "i686-w64-mingw32",
        "user",
        "\t.text\n\t.globl _start\n_start:\n\tmovl _counter, %eax\n\tretl\n\t.data\n\t.globl _pc\n_pc:\n\t.long _counter\n",
    );
    let ld = "i686-w64-mingw32-ld";
    case.ok(ld, &["-shared", "-e", "_DllMainCRTStartup@12", "-o", "lib.dll", &dll, "--out-implib", "lib.dll.a"]);
    case.ok(ld, &["--disable-runtime-pseudo-reloc", "-e", "_start", "-o", "user.exe", &user, "lib.dll.a"]);
    let imports = case.tool("llvm-readobj", &["--coff-imports", "user.exe"]);
    let tables = imports.lines().filter(|line| line.contains("ImportAddressTableRVA")).count();
    assert_eq!(tables, 3, "GNU ld: the IAT plus one descriptor per auto-imported field:\n{imports}");
}

/// GNU ld 2.42/2.44 and LLD 23 keep such a word in `.rela.dyn` (`R_X86_64_RELATIVE` at 0x3009).
#[test]
fn relr_keeps_words_that_land_on_odd_addresses_out() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start: ret\n.section .data.a,\"aw\",@progbits\n.byte 1\n\
         .section .data.b,\"aw\",@progbits\n.globl pointer\npointer: .quad target\n\
         .data\n.balign 8\ntarget: .quad 42\n",
    );
    for flavor in ["ld", "ld.lld"] {
        case.ok(flavor, &["-pie", "-z", "pack-relative-relocs", &obj, "-o", "out"]);
        let pointer = case.symbol_value("out", "pointer").unwrap();
        assert_eq!(pointer % 2, 1, "the fixture puts the word on an odd address");
        let relative: Vec<u64> = case
            .relocations("out")
            .into_iter()
            .filter(|(_, kind)| kind == "R_X86_64_RELATIVE")
            .map(|(offset, _)| offset)
            .collect();
        assert_eq!(relative, [pointer], "{flavor}: GNU ld and LLD 23 keep the odd word in .rela.dyn");
    }
}

/// Also fails
/// `elf_cross_relocation_contracts::ppc64_toc_words_ignore_the_encoded_symbol_in_both_byte_orders`
/// (`R_PPC64_RELATIVE` expected, as LLD 23 writes; passed before).
#[test]
fn gnu_aligned_words_in_byte_aligned_sections_stay_relative() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "powerpc64le-linux-gnu",
        "d",
        ".abiversion 2\n.text\n.globl _start\n_start: blr\n.data\n.globl records\nrecords:\n.quad other\n\
         .quad local+8\n.byte 0\n.quad local\n.globl other\nother: .quad 0\nlocal: .quad 0\n",
    );
    case.ok("ld", &["-shared", &obj, "-o", "d.so"]);
    let records = case.symbol_value("d.so", "records").unwrap();
    let kinds: Vec<(u64, String)> =
        case.relocations("d.so").into_iter().filter(|(offset, _)| *offset >= records + 8).collect();
    assert!(
        kinds.contains(&(records + 8, "R_PPC64_RELATIVE".to_owned())),
        "GNU ld 2.44: the aligned word stays R_PPC64_RELATIVE: {kinds:?}"
    );
    assert!(kinds.contains(&(records + 17, "R_PPC64_UADDR64".to_owned())), "{kinds:?}");
    // Section starts can change the address residue after dynamic sizing.
    for pack in [false, true] {
        let mut args = vec!["-shared", "--section-start=.data=0x20001", &obj, "-o", "d.so"];
        if pack {
            args.extend(["-z", "pack-relative-relocs"]);
        }
        case.ok("ld", &args);
        let records = case.symbol_value("d.so", "records").unwrap();
        let kinds = case.relocations("d.so");
        assert!(kinds.contains(&(records + 8, "R_PPC64_UADDR64".to_owned())), "{kinds:?}");
        assert!(kinds.contains(&(records + 17, "R_PPC64_UADDR64".to_owned())), "{kinds:?}");
    }
    let shifted = case.asm("powerpc64le-linux-gnu", "shifted",
        ".abiversion 2\n.text\n.globl _start\n_start: blr\n.data\n.balign 2\n.short 0\n.globl pointer\npointer: .quad local\nlocal: .quad 9\n");
    case.ok(
        "ld",
        &["-shared", "--section-start=.data=0x20006", "-z", "pack-relative-relocs", &shifted, "-o", "shifted.so"],
    );
    assert_eq!(case.symbol_value("shifted.so", "pointer"), Some(0x20008));
    assert!(case.tool("readelf", &["-rW", "shifted.so"]).contains(".relr.dyn"));
}

#[test]
fn gnu_assignment_after_a_removed_addressed_section_keeps_the_old_dot() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        return;
    }
    let case = Case::new();
    let obj = case.asm(
        "x86_64-linux-gnu",
        "e",
        ".globl _start\n_start: nop\n.section .s0,\"a\"\n.section .s1,\"aw\"\n.long 7\n",
    );
    case.write(
        "a.ld",
        "SECTIONS { .text 0x1000 : { *(.text) } .s0 0x5000 : { *(.s0) } sym = .; .s1 . + 0x30 : { *(.s1) } }",
    );
    case.ok("ld", &["-T", "a.ld", &obj, "-o", "out"]);
    let s1 = case.sections("out").into_iter().find(|s| s.0 == ".s1").map(|s| s.1);
    assert_eq!(s1, Some(0x5030), "GNU ld 2.44: the next address sees the removed section's address");
    assert_eq!(case.symbol_value("out", "sym"), Some(0x1001), "GNU ld 2.44: assignments keep the old dot");
}

#[test]
fn gnu_pe_export_all_keeps_bfd_prefix_filters_and_i386_cdecl_entry_names() {
    if !have("llvm-mc") || !have("llvm-readobj") {
        return;
    }
    let case = Case::new();
    std::os::unix::fs::symlink(bald_executable(), case.path("x86_64-w64-mingw32-ld")).unwrap();
    let exports = |dll: &str| -> Vec<String> {
        case.tool("llvm-readobj", &["--coff-exports", dll])
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Name: ").map(str::to_owned))
            .collect()
    };
    let x64 = case.asm(
        "x86_64-windows-gnu",
        "x",
        ".text\n.globl DllMainCRTStartup, keep, __rtti_x, __builtin_y, __nm_q\nDllMainCRTStartup: ret\nkeep: ret\n\
         __rtti_x: ret\n__builtin_y: ret\n__nm_q: ret\n",
    );
    case.ok(
        "x86_64-w64-mingw32-ld",
        &["-e", "DllMainCRTStartup", "--shared", "--export-all-symbols", &x64, "-o", "x.dll"],
    );
    assert_eq!(exports("x.dll"), ["keep"], "GNU ld and LLD 23 filter __rtti_/__builtin_/__nm_");
    let i386 = case.asm(
        "i686-windows-gnu",
        "e",
        ".text\n.globl _DllMain, _DllEntryPoint, _DllMainCRTStartup\n_DllMain: ret\n_DllEntryPoint: ret\n\
         _DllMainCRTStartup: ret\n",
    );
    case.ok(
        "i686-w64-mingw32-ld",
        &["-e", "_DllMainCRTStartup", "--shared", "--export-all-symbols", &i386, "-o", "e.dll"],
    );
    assert_eq!(
        exports("e.dll"),
        ["DllEntryPoint", "DllMain", "DllMainCRTStartup"],
        "BFD's i386 list names only @12 forms"
    );
}
