//! Mach-O backend tests: core.

use bald_test_support_macho::image::{
    LC_BUILD_VERSION, LC_CODE_SIGNATURE, be32, le32, le64, load_commands, read_at_vmaddr, section,
};
use bald_test_support_macho::macho::{
    Md, exports_text, file_headers, fixups_text, have_clangxx, have_tools, ld64, nm, objdump,
    objdump_d, sym_addr,
};
use std::process::Command;

const STATIC_PROGRAM: &str =
    "int g=5; static int sq(int x){return x*x;} int _start(void){return sq(6)+g;}";

/// The address llvm-objdump annotates at the end of a disassembly line.
fn trailing_address(line: &str) -> Option<u64> {
    line.rsplit("0x")
        .next()
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
}

#[test]
fn arm64_static_headers_and_symbols() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("p.c", STATIC_PROGRAM);
    let exe = t.link_ok(&[&o], &["-static", "-e", "__start"]);

    // `-h` lists sections; segment names are in the load commands.
    let h = objdump(&["--macho", "-h"], &exe);
    assert!(h.contains("__text"), "no __text section:\n{h}");
    let a = objdump(&["--macho", "--all-headers"], &exe);
    assert!(a.contains("__TEXT"), "no __TEXT segment:\n{a}");
    assert!(a.contains("EXECUTE"), "not MH_EXECUTE:\n{a}");
    assert!(
        a.contains("__PAGEZERO") && a.contains("__LINKEDIT"),
        "segments missing:\n{a}"
    );
    assert!(
        !a.to_lowercase().contains("error"),
        "objdump reported errors:\n{a}"
    );

    let n = nm(&exe);
    assert!(n.contains("__start"), "no _start:\n{n}");
    assert!(n.contains("_g"), "no _g:\n{n}");
}

#[test]
fn arm64_branch_and_page_relocations_resolve() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("p.c", STATIC_PROGRAM);
    let exe = t.link_ok(&[&o], &["-static", "-e", "__start"]);

    // A resolved BRANCH26 targets a 4-aligned address inside __text.
    let disasm = objdump_d(&exe);
    let bl = disasm
        .lines()
        .find(|l| l.contains("\tbl\t"))
        .expect("no bl instruction");
    let target = trailing_address(bl).expect("bl target parse");
    assert!(target >= 0x1_0000_0000, "bl target not relocated: {bl}");
    assert_eq!(target & 3, 0, "bl target not instruction-aligned: {bl}");
}

#[test]
fn arm64_adrp_targets_data_page() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("p.c", "int g=5; int _start(void){return g;}");
    let exe = t.link_ok(&[&o], &["-static", "-e", "__start"]);

    let disasm = objdump_d(&exe);
    let g_addr = sym_addr(&exe, "_g");
    let adrp = disasm
        .lines()
        .find(|l| l.contains("\tadrp\t"))
        .expect("no adrp");
    let annotated = trailing_address(adrp).expect("adrp annotation");
    assert_eq!(
        annotated,
        g_addr & !0xfff,
        "adrp page != _g's page ({adrp})"
    );
}

#[test]
fn dylib_exports_and_rebase() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "lib.c",
        "int libglobal=42; long *selfptr=(long*)&libglobal; \
         int libfunc(int x){return x+libglobal;} int libfunc2(int x){return libfunc(x)*2;}",
    );
    let dylib = t.dylib_ok("libfoo.dylib", &[&o]);

    let headers = file_headers(&dylib);
    assert!(
        headers.contains("DynamicLibrary") || headers.contains("DYLIB"),
        "not a dylib:\n{headers}"
    );

    let e = exports_text(&dylib);
    for sym in ["_libglobal", "_libfunc", "_libfunc2", "_selfptr"] {
        assert!(e.contains(sym), "export {sym} missing:\n{e}");
    }

    // The internal pointer `selfptr` is rebased; dyld_info says "rebase", the
    // classic dump "pointer".
    let r = fixups_text(&dylib);
    assert!(
        r.contains("__DATA") && (r.contains("rebase") || r.contains("pointer")),
        "no rebase for selfptr:\n{r}"
    );
}

/// ld64.lld must resolve an import from bald's dylib and record its install
/// name as a dependency.
#[test]
fn dylib_is_consumable_by_ld64() {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc("lib.c", "int libfunc(int x){return x+1;}");
    let dylib = t.dylib_ok("libfoo.dylib", &[&lib]);

    let client = t.cc(
        "client.c",
        "extern int libfunc(int); int client(int x){return libfunc(x)+1;}",
    );
    let client_dylib = t.path("client.dylib");
    let out = Command::new(ld64())
        .args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
            "-dylib",
        ])
        .arg("-o")
        .arg(&client_dylib)
        .arg(&client)
        .arg(&dylib)
        .args([
            "-install_name",
            "/usr/lib/client.dylib",
            "-undefined",
            "dynamic_lookup",
        ])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err.contains("undefined symbol: _libfunc"),
        "ld64 could not resolve _libfunc from bald's dylib:\n{err}"
    );
    assert!(client_dylib.exists(), "ld64 produced no output:\n{err}");

    let text = objdump(&["--macho", "-p"], &client_dylib);
    assert!(
        text.contains("/usr/lib/libfoo.dylib"),
        "bald's install_name not recorded by ld64:\n{text}"
    );
}

/// A call (stub, GOT slot, bind) and a data read (GOT load, bind) from a
/// bald-built dylib.
#[test]
fn dynamic_executable_imports_from_dylib() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc("lib.c", "int libfunc(int x){return x+10;} int libdata=77;");
    let dylib = t.dylib_ok("libfoo.dylib", &[&lib]);

    let main = t.cc(
        "main.c",
        "extern int libfunc(int); extern int libdata; int main(void){return libfunc(5)+libdata;}",
    );
    let exe = t.link_ok(&[&main, &dylib], &[]);

    // An LLVM Mach-O header reader must parse it cleanly.
    file_headers(&exe);

    let pt = objdump(&["--macho", "-p"], &exe);
    assert!(pt.contains("LC_MAIN"), "no LC_MAIN:\n{pt}");
    assert!(pt.contains("/usr/lib/dyld"), "no LC_LOAD_DYLINKER:\n{pt}");
    assert!(
        pt.contains("/usr/lib/libfoo.dylib"),
        "no LC_LOAD_DYLIB:\n{pt}"
    );

    let bt = fixups_text(&exe);
    assert!(
        bt.contains("_libfunc") && bt.contains("_libdata"),
        "binds missing:\n{bt}"
    );
    assert!(
        bt.contains("libfoo"),
        "bind not attributed to libfoo:\n{bt}"
    );

    let dt = objdump(&["--macho", "-d"], &exe);
    assert!(
        dt.contains("symbol stub for: _libfunc"),
        "call not routed via stub:\n{dt}"
    );

    // The stub itself: adrp/ldr/br through the GOT.
    let dst = objdump(&["--macho", "-d", "--section", "__TEXT,__stubs"], &exe);
    assert!(
        dst.contains("adrp") && dst.contains("br\tx16"),
        "stub body wrong:\n{dst}"
    );
}

#[test]
fn unwind_info_generated_from_compact_unwind() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "u.c",
        "int a(int x){return x+1;} int b(int x){int s=0;for(int i=0;i<x;i++)s+=i;return s;} int c(int x){return x*x;}",
    );
    let dylib = t.dylib_ok("libu.dylib", &[&o]);

    let text = objdump(&["--macho", "--unwind-info"], &dylib);
    assert!(
        text.contains("Contents of __unwind_info section"),
        "no __unwind_info:\n{text}"
    );
    assert!(
        text.contains("Version:") && text.contains("Second level index"),
        "malformed:\n{text}"
    );
    let entries = text.matches("function offset=").count();
    assert!(
        entries >= 3,
        "expected ≥3 unwind entries, got {entries}:\n{text}"
    );
}

/// `__unwind_info`'s second-level entries, as (image offset, encoding).
fn unwind_entries(image: &std::path::Path) -> Vec<(u64, u32)> {
    let text = objdump(&["--macho", "--unwind-info"], image);
    text.lines()
        .filter(|line| line.contains("encoding"))
        .filter_map(|line| {
            let hex = |key: &str| -> Option<u64> {
                let at = line.find(key)? + key.len();
                let digits: String = line[at..]
                    .trim_start_matches("0x")
                    .chars()
                    .take_while(char::is_ascii_hexdigit)
                    .collect();
                u64::from_str_radix(&digits, 16).ok()
            };
            let value = line.rsplit("=0x").next()?;
            Some((
                hex("function offset=0x")?,
                u32::from_str_radix(value.trim(), 16).ok()?,
            ))
        })
        .collect()
}

/// x86-64 numbers its compact-unwind modes differently from arm64: DWARF
/// is 4 there, and 3 is a frameless function with a large stack. A
/// DWARF-mode entry gets its FDE's offset, a function with only an FDE
/// gets a DWARF-mode entry of its own, and FDE pointers the assembler
/// resolved in place are relocated, with and without dead stripping.
#[test]
fn x86_64_compact_unwind_modes_and_frames() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // `.cfi_escape` makes a frame compact unwind cannot describe.
    let dwarf_frame = " .cfi_startproc\n pushq %rbp\n .cfi_def_cfa_offset 16\n\
                       .cfi_offset %rbp, -16\n movq %rsp, %rbp\n\
                       .cfi_def_cfa_register %rbp\n .cfi_escape 0x10, 0x03, 0x01, 0x30\n\
                       popq %rbp\n retq\n .cfi_endproc\n";
    let source = format!(
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _dead\n_dead:\n{dwarf_frame}\
         .globl _f\n_f:\n{dwarf_frame}\
         .globl _g\n_g:\n .cfi_startproc\n retq\n .cfi_endproc\n\
         .globl _big\n_big:\n .cfi_startproc\n subq $100008, %rsp\n\
         .cfi_def_cfa_offset 100016\n addq $100008, %rsp\n retq\n .cfi_endproc\n\
         .globl _main\n_main:\n .cfi_startproc\n pushq %rbp\n .cfi_def_cfa_offset 16\n\
         .cfi_offset %rbp, -16\n movq %rsp, %rbp\n .cfi_def_cfa_register %rbp\n\
         callq _f\n callq _g\n callq _big\n popq %rbp\n retq\n .cfi_endproc\n\
         .subsections_via_symbols\n"
    );
    let o = t.cc_for("x86_64-apple-macos11", "x.s", &source);
    for flags in [&[][..], &["-dead_strip"][..]] {
        let mut args = vec!["-static", "-e", "_main", "-arch", "x86_64"];
        args.extend_from_slice(flags);
        let exe = t.link_ok(&[&o], &args);
        let d = std::fs::read(&exe).unwrap();
        let entries = unwind_entries(&exe);
        let base = sym_addr(&exe, "__mh_execute_header");
        let eh = section(&d, "__eh_frame").expect("no __eh_frame");
        let encoding = |name: &str| -> u32 {
            let offset = sym_addr(&exe, name) - base;
            entries
                .iter()
                .find(|&&(at, _)| at == offset)
                .unwrap_or_else(|| panic!("{flags:?}: no entry for {name}: {entries:x?}"))
                .1
        };
        assert_eq!(encoding("_big") >> 24, 3, "{flags:?}: _big lost STACK_IND");
        assert_eq!(
            encoding("_main") >> 24,
            1,
            "{flags:?}: _main lost RBP_FRAME"
        );
        for name in ["_f", "_g"] {
            let encoding = encoding(name);
            assert_eq!(encoding >> 24, 4, "{flags:?}: {name} is not DWARF mode");
            // The FDE at the offset the entry names describes the function.
            let fde = u64::from(encoding & 0x00ff_ffff);
            let field = eh.file_offset as usize + fde as usize + 8;
            let pc_begin = (eh.address + fde + 8).wrapping_add(le64(&d, field));
            assert_eq!(
                pc_begin,
                sym_addr(&exe, name),
                "{flags:?}: {name}'s entry names the FDE at {fde:#x}, for {pc_begin:#x}"
            );
        }
    }
}

/// `-r` gives an x86-64 FDE's in-place pc_begin a relocation before
/// merging moves the sections, as a final link does: copied as it is, the
/// second object's FDEs point wherever their in-object distance lands, and
/// the final link finds no FDE for its DWARF-mode functions.
#[test]
fn x86_64_relocatable_output_keeps_fde_pointers() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let object = |name: &str| {
        t.cc_for(
            "x86_64-apple-macos11",
            &format!("{name}.s"),
            &format!(
                ".section __TEXT,__text,regular,pure_instructions\n\
                 .globl _{name}_leaf\n_{name}_leaf:\n .cfi_startproc\n retq\n .cfi_endproc\n\
                 .globl _{name}\n_{name}:\n .cfi_startproc\n pushq %rbp\n\
                 .cfi_def_cfa_offset 16\n .cfi_offset %rbp, -16\n movq %rsp, %rbp\n\
                 .cfi_def_cfa_register %rbp\n .cfi_escape 0x10, 0x03, 0x01, 0x30\n\
                 popq %rbp\n retq\n .cfi_endproc\n\
                 .subsections_via_symbols\n"
            ),
        )
    };
    let (a, b) = (object("a"), object("b"));
    let partial = t.link_to_ok("ab.o", &[&a, &b], &["-r", "-arch", "x86_64"]);
    let exe = t.link_ok(&[&partial], &["-static", "-e", "_a", "-arch", "x86_64"]);
    let d = std::fs::read(&exe).unwrap();
    let entries = unwind_entries(&exe);
    let base = sym_addr(&exe, "__mh_execute_header");
    let eh = section(&d, "__eh_frame").expect("no __eh_frame");
    for name in ["_a", "_b"] {
        let offset = sym_addr(&exe, name) - base;
        let encoding = entries
            .iter()
            .find(|&&(at, _)| at == offset)
            .unwrap_or_else(|| panic!("no entry for {name}: {entries:x?}"))
            .1;
        assert_eq!(encoding >> 24, 4, "{name} is not DWARF mode");
        let fde = u64::from(encoding & 0x00ff_ffff);
        let field = eh.file_offset as usize + fde as usize + 8;
        let pc_begin = (eh.address + fde + 8).wrapping_add(le64(&d, field));
        assert_eq!(
            pc_begin,
            sym_addr(&exe, name),
            "{name}'s entry names the FDE at {fde:#x}, for {pc_begin:#x}"
        );
    }
}

/// A function without a compact-unwind record gets an encoding-0 entry,
/// rather than inheriting the unwind of the function before it.
#[test]
fn function_without_compact_unwind_gets_no_unwind_entry() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "gap.s",
        ".section __TEXT,__text,regular,pure_instructions\n\
         .globl _a\n_a:\n .cfi_startproc\n stp x29, x30, [sp, #-16]!\n mov x29, sp\n\
         .cfi_def_cfa w29, 16\n .cfi_offset w30, -8\n .cfi_offset w29, -16\n\
         ldp x29, x30, [sp], #16\n ret\n .cfi_endproc\n\
         .globl _b\n_b:\n ret\n\
         .globl _c\n_c:\n .cfi_startproc\n ret\n .cfi_endproc\n\
         .subsections_via_symbols\n",
    );
    let dylib = t.dylib_ok("libgap.dylib", &[&o]);
    let entries = unwind_entries(&dylib);
    let at = |name: &str| sym_addr(&dylib, name);
    let encoding = |name: &str| {
        entries
            .iter()
            .find(|&&(offset, _)| offset == at(name))
            .map(|&(_, encoding)| encoding)
    };
    assert_eq!(encoding("_a"), Some(0x0400_0000), "{entries:x?}");
    assert_eq!(
        encoding("_b"),
        Some(0),
        "_b inherits _a's unwind: {entries:x?}"
    );
    assert_eq!(encoding("_c"), Some(0x0200_0000), "{entries:x?}");
}

/// A compact-unwind record whose fields name a symbol keeps the addend in
/// the field, and one naming its personality by section, which would need a
/// slot no symbol names, is refused rather than dropped. The assembler names
/// `__compact_unwind` targets by section itself, so the section is renamed
/// into place after assembly.
#[test]
fn compact_unwind_symbol_fields_keep_their_addends() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let record = |name: &str, personality: &str| {
        let o = t.cc_for(
            "x86_64-apple-macos11",
            &format!("{name}.s"),
            &format!(
                ".section __TEXT,__text,regular,pure_instructions\n\
                 Lpersonality: retq\n\
                 .globl _g\n_g:\n nop\n retq\n\
                 .section __LD,__compact_unwinX\n\
                 .quad _g+1\n.long 1\n.long 0x02000000\n.quad {personality}\n.quad 0\n\
                 .subsections_via_symbols\n"
            ),
        );
        let bytes = std::fs::read(&o).unwrap();
        let at = bytes
            .windows(16)
            .position(|name| name == b"__compact_unwinX")
            .expect("no section to rename");
        let mut bytes = bytes;
        bytes[at + 15] = b'd';
        std::fs::write(&o, bytes).unwrap();
        o
    };
    let o = record("addend", "0");
    let dylib = t.link_to_ok("libaddend.dylib", &[&o], &["-dylib", "-arch", "x86_64"]);
    let g = sym_addr(&dylib, "_g");
    let entries = unwind_entries(&dylib);
    assert!(
        entries.contains(&(g + 1, 0x0200_0000)),
        "no entry at _g+1 ({:#x}): {entries:x?}",
        g + 1
    );
    let o = record("personality", "Lpersonality");
    let (_, output) = t.link_to(
        "libpersonality.dylib",
        &[&o],
        &["-dylib", "-arch", "x86_64"],
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains("personality by section"),
        "a section-based personality linked:\n{error}"
    );
}

/// A personality defined in the same object is named by section: clang
/// resolves the compact-unwind record's reference to the personality to its
/// address in `__text`. The record takes the personality of the global
/// defined there, through a slot holding that global's address, as with lld.
#[test]
fn compact_unwind_personality_named_by_section() {
    if !have_tools() || !have_clangxx() {
        eprintln!("skipping: arm64 cross toolchain or clang++ unavailable");
        return;
    }
    let t = Md::new();
    for arch in ["arm64", "x86_64"] {
        let o = t.compile(
            &["clang++", "-target", &format!("{arch}-apple-macos11")],
            &format!("pers-{arch}.cpp"),
            "extern \"C\" int __gxx_personality_v0(int, int, unsigned long, void *, void *) \
             { return 0; }\n\
             void may_throw(int);\n\
             int user(int x) { try { may_throw(x); } catch (int i) { return i; } return 0; }\n",
            &["-O2"],
        );
        let dylib = t.link_to_ok(
            &format!("libpers-{arch}.dylib"),
            &[&o],
            &[
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "11",
                "11",
                "-undefined",
                "dynamic_lookup",
            ],
        );
        let info = objdump(&["--macho", "--unwind-info"], &dylib);
        assert!(
            info.contains("Number of personality functions in array:  0x1"),
            "{arch}: no personality:\n{info}"
        );
        let slot = info
            .lines()
            .find_map(|line| line.trim().strip_prefix("personality[1]: 0x"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            .expect("no personality[1]");
        let user = sym_addr(&dylib, "__Z4useri");
        let entries = unwind_entries(&dylib);
        assert!(
            entries
                .iter()
                .any(|&(offset, encoding)| offset == user && encoding & 0x3000_0000 == 0x1000_0000),
            "{arch}: user does not use personality 1: {entries:x?}"
        );
        let image = std::fs::read(&dylib).unwrap();
        let pointer = read_at_vmaddr(&image, slot, 8).expect("personality slot unreadable");
        assert_eq!(
            le64(&pointer, 0),
            sym_addr(&dylib, "___gxx_personality_v0"),
            "{arch}: the personality slot does not hold the personality"
        );
    }
}

#[test]
fn platform_version_reaches_final_and_relocatable_load_commands() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let object = t.cc_for(
        "arm64-apple-ios17.2-simulator",
        "platform.c",
        "int platform_symbol(void) { return 7; }",
    );
    let requested = ["-platform_version", "ios-simulator", "17.2", "18.1.3"];

    for (name, mode) in [("platform.dylib", "-dylib"), ("platform.partial.o", "-r")] {
        let flags: Vec<&str> = std::iter::once(mode).chain(requested).collect();
        let output = t.link_to_ok(name, &[&object], &flags);
        let data = std::fs::read(&output).unwrap();
        let build_version = load_commands(&data)
            .into_iter()
            .find(|c| c.cmd == LC_BUILD_VERSION)
            .map(|c| {
                (
                    le32(&data, c.offset + 8),
                    le32(&data, c.offset + 12),
                    le32(&data, c.offset + 16),
                )
            });
        assert_eq!(
            build_version,
            Some((7, (17 << 16) | (2 << 8), (18 << 16) | (1 << 8) | 3))
        );
    }
}

/// The import machinery on x86-64: a jmpq-*GOT(%rip) stub and a RIP-relative
/// GOT load.
#[test]
fn x86_64_dynamic_executable_imports_from_dylib() {
    if !have_tools() {
        eprintln!("skipping: cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc_for(
        "x86_64-apple-macos11",
        "impl.c",
        "int lib_add(int a,int b){return a+b;} int lib_val=30;",
    );
    let dylib = t.dylib_ok("libimpl.dylib", &[&lib]);

    let main = t.cc_for(
        "x86_64-apple-macos11",
        "main.c",
        "extern int lib_add(int,int); extern int lib_val; int main(void){return lib_add(2,3)+lib_val;}",
    );
    let exe = t.link_ok(&[&main, &dylib], &[]);

    let headers = file_headers(&exe);
    assert!(
        headers.contains("x86-64") || headers.contains("X86_64"),
        "not x86-64:\n{headers}",
    );

    let bt = fixups_text(&exe);
    assert!(
        bt.contains("_lib_add") && bt.contains("_lib_val") && bt.contains("libimpl"),
        "binds:\n{bt}"
    );
    let dt = objdump(&["--macho", "-d"], &exe);
    assert!(
        dt.contains("symbol stub for: _lib_add"),
        "call not via stub:\n{dt}"
    );
    assert!(dt.contains("_lib_val"), "data import not resolved:\n{dt}");
}

#[test]
fn dylib_imports_from_another_dylib() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let base = t.cc(
        "base.c",
        "int base_fn(int x){return x+100;} int base_val=7;",
    );
    let basedylib = t.dylib_ok("libbase.dylib", &[&base]);

    let mid = t.cc(
        "mid.c",
        "extern int base_fn(int); extern int base_val; \
         int mid_fn(int x){return base_fn(x)+base_val;}",
    );
    let middylib = t.dylib_ok("libmid.dylib", &[&mid, &basedylib]);

    assert!(
        objdump(&["--macho", "-p"], &middylib).contains("/usr/lib/libbase.dylib"),
        "no LC_LOAD_DYLIB"
    );
    let bt = fixups_text(&middylib);
    assert!(
        bt.contains("_base_fn") && bt.contains("libbase"),
        "import not bound:\n{bt}"
    );
}

/// The personality of a C++ dylib with try/catch is imported through the
/// GOT and referenced by the unwind info.
#[test]
fn cxx_dylib_with_exceptions_binds_personality() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // A minimal C++ runtime stub dylib exporting the exact raw symbol names.
    let rt_o = t.cc_with(
        "rt.s",
        ".text\n\
         .globl ___gxx_personality_v0\n___gxx_personality_v0:\n ret\n\
         .globl __Unwind_Resume\n__Unwind_Resume:\n ret\n\
         .globl ___cxa_allocate_exception\n___cxa_allocate_exception:\n ret\n\
         .globl ___cxa_begin_catch\n___cxa_begin_catch:\n ret\n\
         .globl ___cxa_end_catch\n___cxa_end_catch:\n ret\n\
         .globl ___cxa_throw\n___cxa_throw:\n ret\n\
         .data\n.globl __ZTVN10__cxxabiv117__class_type_infoE\n\
         __ZTVN10__cxxabiv117__class_type_infoE:\n .quad 0\n",
        &[],
    );
    let rtdylib = t.dylib_ok("librt.dylib", &[&rt_o]);

    let obj = t.cxx_with(
        "exc.cpp",
        "struct E{}; int risky(int x){if(x<0)throw E{};return x*2;} \
         int safe(int x){try{return risky(x);}catch(E&){return -1;}}",
        &["-O0"],
    );
    let dylib = t.dylib_ok("libexc.dylib", &[&obj, &rtdylib]);

    let uit = objdump(&["--macho", "--unwind-info"], &dylib);
    assert!(
        uit.contains("Number of personality functions in array:  0x1"),
        "no personality:\n{uit}"
    );
    let binds = fixups_text(&dylib);
    assert!(
        binds.contains("___gxx_personality_v0"),
        "personality not bound"
    );
}

/// A tentative definition (-fcommon) is allocated in __common and exported,
/// not mistaken for an import.
#[test]
fn common_symbols_allocated_in_common() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc_with(
        "com.c",
        "int counter;\nint bump(void){return ++counter;}\nint read_c(void){return counter;}\n",
        &["-fcommon", "-O1"],
    );
    let dylib = t.dylib_ok("libcom.dylib", &[&o]);

    assert!(
        objdump(&["--macho", "-h"], &dylib).contains("__common"),
        "no __common section"
    );
    let exports = exports_text(&dylib);
    assert!(exports.contains("_counter"), "_counter not exported");
    let binds = fixups_text(&dylib);
    assert!(
        !binds.contains("_counter"),
        "_counter wrongly bound as import"
    );
}

/// A _Thread_local variable: __thread_data/_vars/_bss, a __thread_ptrs slot
/// per TLV, a bind to __tlv_bootstrap, and TLVP relocations resolved.
#[test]
fn thread_local_variables() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // Stub dylib providing dyld's TLV bootstrap thunk.
    let stub_o = t.cc_with(
        "tlvstub.s",
        ".text\n.globl __tlv_bootstrap\n__tlv_bootstrap:\n ret\n",
        &[],
    );
    let stubdylib = t.dylib_ok("libtlv.dylib", &[&stub_o]);

    let o = t.cc(
        "tls.c",
        "_Thread_local int tv = 5; _Thread_local int tb; \
         int get(void){return tv;} void set(int x){tv=x; tb=x*2;}",
    );
    let dylib = t.dylib_ok("libtls.dylib", &[&o, &stubdylib]);

    let ht = objdump(&["--macho", "-h"], &dylib);
    for s in [
        "__thread_data",
        "__thread_vars",
        "__thread_ptrs",
        "__thread_bss",
    ] {
        assert!(ht.contains(s), "missing {s}:\n{ht}");
    }
    let binds = fixups_text(&dylib);
    assert!(binds.contains("__tlv_bootstrap"), "thunk not bound");
    // Access goes through the pointer table then the descriptor thunk.
    let dt = objdump(&["--macho", "-d"], &dylib);
    assert!(dt.contains("blr"), "no thunk call in TLV access:\n{dt}");
}

/// The ad-hoc LC_CODE_SIGNATURE is a SuperBlob holding a CodeDirectory whose
/// codeLimit and page-slot count are self-consistent.
#[test]
fn adhoc_code_signature_is_well_formed() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc("p.c", "int g=5; int _start(void){return g;}");
    let exe = t.link_ok(&[&o], &["-static", "-e", "__start"]);
    let data = std::fs::read(&exe).unwrap();

    let sig = load_commands(&data)
        .into_iter()
        .rfind(|c| c.cmd == LC_CODE_SIGNATURE)
        .expect("no LC_CODE_SIGNATURE");
    let soff = le32(&data, sig.offset + 8) as usize;
    let ssize = le32(&data, sig.offset + 12) as usize;
    let sb = &data[soff..soff + ssize];
    assert_eq!(be32(sb, 0), 0xfade_0cc0, "SuperBlob magic");
    assert_eq!(be32(sb, 8), 1, "one sub-blob");
    // magic, length, count, then {type, offset} records: index[0].offset.
    let cd_off = be32(sb, 16) as usize;
    let cd = &sb[cd_off..];
    assert_eq!(be32(cd, 0), 0xfade_0c02, "CodeDirectory magic");
    let flags = be32(cd, 12);
    assert_eq!(flags & 0x2, 0x2, "CS_ADHOC not set");
    let code_limit = be32(cd, 32);
    assert_eq!(code_limit as usize, soff, "codeLimit != signature offset");
    let n_code = be32(cd, 28);
    let expected = (soff as u64).div_ceil(4096) as u32;
    assert_eq!(n_code, expected, "nCodeSlots mismatch");
    // hashType SHA-256, hashSize 32, pageSize log2 12.
    assert_eq!(cd[36], 32, "hashSize");
    assert_eq!(cd[37], 2, "hashType SHA-256");
    assert_eq!(cd[39], 12, "pageSize log2");
}

#[test]
fn arm64_unsigned_pointer_and_cross_object() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let a = t.cc(
        "a.c",
        "extern long target; long *p=&target; extern int bf(int); int _start(void){return bf(3)+(int)*p;}",
    );
    let b = t.cc("b.c", "long target=99; int bf(int x){return x+1;}");
    let exe = t.link_ok(&[&a, &b], &["-static", "-e", "__start"]);

    let n = nm(&exe);
    assert!(
        n.contains("_bf") && n.contains("_target") && n.contains("_p"),
        "symbols:\n{n}"
    );

    // The pointer word `p` must hold the linked address of `target`.
    let p_addr = sym_addr(&exe, "_p");
    let target_addr = sym_addr(&exe, "_target");
    let text = objdump(&["--macho", "-s", "--section", "__DATA,__data"], &exe);
    // Rows start with a zero-padded address; compare it numerically.
    let row = text
        .lines()
        .find(|l| {
            l.split_whitespace()
                .next()
                .and_then(|a| u64::from_str_radix(a.trim_end_matches(':'), 16).ok())
                == Some(p_addr)
        })
        .unwrap_or_else(|| panic!("no data row at {p_addr:x}:\n{text}"));
    // `--macho -s` prints host-order 32-bit words, not raw bytes.
    let words: Vec<u32> = row
        .split_whitespace()
        .skip(1)
        .take(2)
        .map(|w| u32::from_str_radix(w, 16).unwrap())
        .collect();
    let stored = words[0] as u64 | ((words[1] as u64) << 32);
    assert_eq!(stored, target_addr, "pointer p does not hold &target");
}

/// Corrupt objects get a clean error: never a panic (exit 101), a signal
/// (including an abort from a huge allocation), or a hang. The mutations hit
/// the header's ncmds/sizeofcmds and the load-command words.
#[test]
fn macho_malformed_objects_are_rejected_without_crashing() {
    if !have_tools() {
        eprintln!("skipping: no arm64-apple cross toolchain");
        return;
    }
    let m = Md::new();
    let obj = m.cc(
        "victim.c",
        "extern int ext(int);\nint data[4];\nint f(int x){ return ext(x) + data[x&3]; }\n",
    );
    let good = std::fs::read(&obj).unwrap();
    assert_eq!(&good[0..4], &[0xcf, 0xfa, 0xed, 0xfe]); // MH_MAGIC_64, little-endian

    let mut variants: Vec<Vec<u8>> = Vec::new();
    for cut in [
        32usize,
        48,
        96,
        good.len() / 2,
        good.len().saturating_sub(4),
    ] {
        if cut < good.len() {
            variants.push(good[..cut].to_vec());
        }
    }
    let patched = |at: usize, v: u32| {
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        b
    };
    let edges: [u32; 6] = [0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_fff0, 0xffff_ffff];
    for off in [16usize, 20] {
        for v in edges {
            variants.push(patched(off, v));
        }
    }
    for word in 0..40usize {
        let at = 32 + word * 4;
        if at + 4 > good.len() {
            break;
        }
        for v in [0xffff_ffffu32, 0x8000_0000, 1] {
            variants.push(patched(at, v));
        }
    }

    for (i, v) in variants.iter().enumerate() {
        let p = m.path(&format!("mm{i}.o"));
        std::fs::write(&p, v).unwrap();
        for mode in [&["-arch", "arm64", "-dylib"][..], &["-arch", "arm64"][..]] {
            let out = bald_test_support_macho::macho::link_command()
                .arg("--no-fork")
                .arg("-o")
                .arg(m.path(&format!("mm{i}.out")))
                .args(mode)
                .arg(&p)
                .output()
                .expect("run bald");
            let code = out.status.code();
            assert!(
                code.is_some() && code != Some(101),
                "bald crashed on malformed Mach-O variant {i} (mode {mode:?}): status={:?}\nstderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// Local and private-extern absolute symbols are listed as non-external
/// with their values, as lld lists them; they were left out.
#[test]
fn local_absolute_symbols_are_listed() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "abs.s",
        ".text\n.p2align 2\n.globl _main\n_main: ret\n\
         .globl _abs\n_abs = 0x1234\n\
         .private_extern _habs\n_habs = 0x5678\n\
         _labs = 0x9abc\n\
         .subsections_via_symbols\n",
    );
    let exe = t.link_ok(&[&o], &["-static", "-e", "_main"]);
    let symbols = bald_test_support_macho::macho::nm_with(&["-m"], &exe);
    for (name, line) in [
        ("_abs", "0000000000001234 (absolute) external _abs"),
        (
            "_habs",
            "0000000000005678 (absolute) non-external (was a private external) _habs",
        ),
        ("_labs", "0000000000009abc (absolute) non-external _labs"),
    ] {
        assert!(
            symbols.lines().any(|l| l.trim() == line),
            "{name} is not listed as `{line}`:\n{symbols}"
        );
    }
}

/// An import every reference to is weak is N_WEAK_REF in the symbol table,
/// as ld64 marks it, whichever fixup format binds it; a strong import is not.
#[test]
fn weak_import_symbols_carry_weak_ref() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let lib = t.cc(
        "lib.s",
        ".text\n.globl _strong\n_strong: ret\n.globl _optional\n_optional: ret\n",
    );
    let lib = t.dylib_ok("libweakref.dylib", &[&lib]);
    let user = t.cc(
        "user.s",
        ".text\n.p2align 2\n.globl _f\n_f:\n bl _strong\n ret\n\
         .weak_reference _optional\n\
         .section __DATA,__data\n.p2align 3\n.quad _optional\n",
    );
    for version in ["11", "13"] {
        let out = t.link_to_ok(
            &format!("libuser{version}.dylib"),
            &[&user, &lib],
            &["-dylib", "-platform_version", "macos", version, version],
        );
        let symbols = bald_test_support_macho::macho::nm_with(&["-m"], &out);
        let line = |name: &str| {
            symbols
                .lines()
                .find(|line| line.ends_with(&format!(" {name} (from libweakref)")))
                .unwrap_or_else(|| panic!("{version}: no {name}:\n{symbols}"))
                .to_owned()
        };
        assert!(line("_optional").contains("weak external"), "{symbols}");
        assert!(!line("_strong").contains("weak external"), "{symbols}");
    }
}

#[test]
fn common_visibility_and_export_lists_match_ld64() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    for (target, arch) in [
        ("arm64-apple-macos11", "arm64"),
        ("x86_64-apple-macos11", "x86_64"),
    ] {
        let object = t.compile(
            &["clang", "-target", target],
            &format!("common-{arch}.c"),
            "int visible; __attribute__((visibility(\"hidden\"))) int hidden;\n\
             int answer(void){ return visible + hidden; }",
            &["-fcommon", "-O1"],
        );
        // ld64.lld (23 too) does not apply export lists to commons. For list cases,
        // compare its policy on equivalent zero-initialized definitions.
        let regular = t.compile(
            &["clang", "-target", target],
            &format!("regular-{arch}.c"),
            "int visible; __attribute__((visibility(\"hidden\"))) int hidden;\n\
             int answer(void){ return visible + hidden; }",
            &["-fno-common", "-O1"],
        );
        for (flags, visible) in [
            (vec![], true),
            (vec!["-exported_symbol", "_answer"], false),
            (vec!["-unexported_symbol", "_visible"], false),
        ] {
            let mut options = vec![
                "-dylib",
                "-arch",
                arch,
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
            ];
            options.extend(flags);
            let bald = t.link_to_ok("common.dylib", &[&object], &options);
            let reference = t.path("reference.dylib");
            let status = Command::new(ld64())
                .args(&options)
                .arg("-o")
                .arg(&reference)
                .arg(if visible { &object } else { &regular })
                .output()
                .unwrap();
            assert!(
                status.status.success(),
                "{}",
                String::from_utf8_lossy(&status.stderr)
            );
            for image in [&bald, &reference] {
                let exports = exports_text(image);
                assert!(!exports.contains("_hidden"), "{exports}");
                assert_eq!(exports.contains("_visible"), visible, "{exports}");
                let symbols = bald_test_support_macho::macho::nm_with(&["-m"], image);
                for (name, external) in [("_hidden", false), ("_visible", visible)] {
                    let line = symbols
                        .lines()
                        .find(|line| line.ends_with(&format!(" {name}")))
                        .unwrap();
                    assert_eq!(!line.contains("non-external"), external, "{symbols}");
                }
                let data = std::fs::read(image).unwrap();
                let command = load_commands(&data)
                    .into_iter()
                    .find(|command| command.cmd == 0xb)
                    .unwrap();
                let table = load_commands(&data)
                    .into_iter()
                    .find(|command| command.cmd == 2)
                    .unwrap();
                let offset = le32(&data, table.offset + 8) as usize;
                let locals = le32(&data, command.offset + 12) as usize;
                let external_start = le32(&data, command.offset + 16) as usize;
                let external_count = le32(&data, command.offset + 20) as usize;
                assert_eq!(external_start, locals);
                for index in 0..locals + external_count {
                    assert_eq!(data[offset + 16 * index + 4] & 1 != 0, index >= locals);
                }
            }
        }
    }
}

#[test]
fn merged_commons_keep_public_visibility_in_either_order() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let private = t.cc("private.s", ".comm _value,4,2\n.private_extern _value\n");
    let public = t.cc("public.s", ".comm _value,8,3\n");
    for objects in [
        [private.as_path(), public.as_path()],
        [public.as_path(), private.as_path()],
    ] {
        let bald = t.dylib_ok("merged.dylib", &objects);
        let reference = t.path("reference.dylib");
        let output = Command::new(ld64())
            .args([
                "-arch",
                "arm64",
                "-platform_version",
                "macos",
                "11.0",
                "11.0",
                "-dylib",
                "-o",
            ])
            .arg(&reference)
            .args(objects)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for image in [&bald, &reference] {
            assert!(exports_text(image).contains("_value"));
            let symbols = bald_test_support_macho::macho::nm_with(&["-m"], image);
            let line = symbols
                .lines()
                .find(|line| line.ends_with(" _value"))
                .unwrap();
            assert!(!line.contains("non-external"), "{symbols}");
            assert_eq!(sym_addr(image, "_value") & 7, 0);
        }
    }
}

#[test]
fn common_aliases_keep_visibility_before_export_filtering() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc_with(
        "aliases.c",
        "int visible; __attribute__((visibility(\"hidden\"))) int hidden;",
        &["-fcommon"],
    );
    for flags in [
        vec![],
        vec!["-exported_symbol", "_visible_alias"],
        vec!["-exported_symbol", "_visible_alias", "-x"],
    ] {
        let mut options = vec![
            "-dylib",
            "-alias",
            "_visible_mid",
            "_visible_alias",
            "-alias",
            "_visible",
            "_visible_mid",
            "-alias",
            "_hidden_mid",
            "_hidden_alias",
            "-alias",
            "_hidden",
            "_hidden_mid",
        ];
        options.extend(&flags);
        let image = t.link_to_ok("aliases.dylib", &[&object], &options);
        let exports = exports_text(&image);
        assert!(exports.contains("_visible_alias"), "{exports}");
        assert!(!exports.contains("_hidden"), "{exports}");
        let symbols = bald_test_support_macho::macho::nm_with(&["-m"], &image);
        for name in ["_hidden", "_hidden_mid", "_hidden_alias"] {
            if flags.contains(&"-x") {
                assert!(
                    !symbols
                        .lines()
                        .any(|line| line.ends_with(&format!(" {name}"))),
                    "{symbols}"
                );
            } else {
                let line = symbols
                    .lines()
                    .find(|line| line.ends_with(&format!(" {name}")))
                    .unwrap();
                assert!(line.contains("non-external"), "{symbols}");
            }
        }
        let line = symbols
            .lines()
            .find(|line| line.ends_with(" _visible_alias"))
            .unwrap();
        assert!(!line.contains("non-external"), "{symbols}");
    }
}

#[test]
fn hidden_archives_hide_common_and_absolute_definitions() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let member = t.cc_with("member.c", "int archive_common;\nasm(\".globl _archive_absolute\\n_archive_absolute = 23\");\nint archive_function(void){ return archive_common; }", &["-fcommon"]);
    let library = t.archive("libhidden.a", &[&member]);
    if !cfg!(target_os = "macos") {
        let output = bald_test_support_macho::macho::llvm_tool("llvm-ranlib")
            .arg(&library)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let caller = t.cc(
        "caller.c",
        "int archive_function(void); int answer(void){ return archive_function(); }",
    );
    let dir = t.path("");
    let options = [
        "-dylib",
        "-arch",
        "arm64",
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
        "-L",
        dir.to_str().unwrap(),
        "-hidden-lhidden",
    ];
    let bald = t.link_to_ok("hidden.dylib", &[&caller], &options);
    let reference = t.path("reference.dylib");
    let output = Command::new(ld64())
        .args(options)
        .arg("-o")
        .arg(&reference)
        .arg(&caller)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for image in [&bald, &reference] {
        let exports = exports_text(image);
        assert!(exports.contains("_answer"), "{exports}");
        assert!(!exports.contains("_archive_"), "{exports}");
        let symbols = bald_test_support_macho::macho::nm_with(&["-m"], image);
        for name in ["_archive_common", "_archive_absolute", "_archive_function"] {
            let line = symbols
                .lines()
                .find(|line| line.ends_with(&format!(" {name}")))
                .unwrap();
            assert!(line.contains("non-external"), "{symbols}");
        }
    }
}
