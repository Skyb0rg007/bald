//! Mach-O backend tests: debug symbols.

use bald_test_support_macho::image::{
    DylibCommand, LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, be32, dylib_commands, le32, le64,
    load_commands, macho_sections, section, section_size, segments, symbol_table,
};
use bald_test_support_macho::macho::{
    ARM64, Md, Sdk, assert_success, can_execute_macho, exit_code, have_clangxx, native_sdk, nm, run,
};
use std::collections::HashMap;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// A `-g` link gets a debug map (N_SO, N_OSO and N_FUN stabs) rather than a
/// copy of the DWARF, and lldb and dsymutil can both follow it.
#[test]
fn a_debug_build_gets_a_debug_map_instead_of_embedded_dwarf() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let obj = t.cc_with(
        "dbg.c",
        "int helper(int x){ return x*3; }\nint main(void){ return helper(14); }\n",
        &["-isysroot", &sdk.path, "-g"],
    );
    let exe = t.link_to_ok("dbg.out", &[&obj], &sdk.libs());
    assert_eq!(exit_code(&exe), Some(42), "the program misbehaved");

    // 1. No DWARF in the image, and the stabs that replace it are present.
    let d = std::fs::read(&exe).unwrap();
    let dwarf_sects = macho_sections(&d)
        .1
        .iter()
        .filter(|s| s.segment == "__DWARF")
        .count();
    assert_eq!(
        dwarf_sects, 0,
        "__DWARF was copied into the image instead of being mapped"
    );

    let stabs: Vec<(u8, String)> = symbol_table(&d)
        .into_iter()
        .filter(|s| s.n_type & 0xe0 != 0)
        .map(|s| (s.n_type, s.name))
        .collect();
    assert!(
        stabs
            .iter()
            .any(|(t, n)| *t == 0x64 && n.ends_with("dbg.c")),
        "no N_SO naming the source: {stabs:?}"
    );
    assert!(
        stabs
            .iter()
            .any(|(t, n)| *t == 0x66 && n.ends_with("dbg.o")),
        "no N_OSO naming the object: {stabs:?}"
    );
    assert!(
        stabs.iter().any(|(t, n)| *t == 0x24 && n == "_helper"),
        "no N_FUN for _helper: {stabs:?}"
    );

    // 2. lldb resolves a breakpoint to a source line through the map.
    if Command::new("xcrun")
        .args(["lldb", "--version"])
        .output()
        .is_ok()
    {
        let cmds = t.path("cmds.lldb");
        std::fs::write(&cmds, "breakpoint set --name helper\nquit\n").unwrap();
        let r = Command::new("xcrun")
            .args(["lldb", "-b", "-s"])
            .arg(&cmds)
            .arg(&exe)
            .output()
            .unwrap();
        let o = String::from_utf8_lossy(&r.stdout);
        assert!(
            o.contains("dbg.c:1"),
            "lldb did not find the source line through the debug map:\n{o}"
        );
    }

    // 3. dsymutil builds a .dSYM from it.
    if Command::new("xcrun")
        .args(["dsymutil", "--version"])
        .output()
        .is_ok()
    {
        let r = Command::new("xcrun")
            .arg("dsymutil")
            .arg(&exe)
            .output()
            .unwrap();
        assert_success(&r, "dsymutil");
        let dsym = exe.with_extension("out.dSYM");
        let dsym = if dsym.exists() {
            dsym
        } else {
            PathBuf::from(format!("{}.dSYM", exe.display()))
        };
        assert!(
            dsym.exists(),
            "dsymutil produced no .dSYM at {}",
            dsym.display()
        );
    }
}

/// `-dead_strip` prunes __eh_frame, and every FDE that survives still points
/// at its own function: moving an entry must recompute its CIE pointer and
/// the `pc_begin` addend.
///
/// Written in assembly: on arm64 a C++ program has no `__eh_frame`, and only
/// `.cfi_personality` forces the DWARF form.
/// The debug map names a thin archive's member by its stored name, as
/// ld64 does and dsymutil looks it up: `libt.a(deep/f.o)` for `deep/f.o` in
/// `sub/libt.a`, not by the path it was opened by.
#[test]
fn the_debug_map_names_thin_archive_members_by_their_stored_name() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let main = t.cc_with(
        "m.c",
        "int f(void); int main(void){ return f(); }\n",
        &["-g"],
    );
    std::fs::create_dir_all(t.path("sub/deep")).unwrap();
    let member = t.cc_with("sub/deep/f.c", "int f(void){ return 42; }\n", &["-g"]);
    assert_eq!(member, t.path("sub/deep/f.o"));
    let out = bald_test_support_macho::macho::llvm_tool("llvm-ar")
        .current_dir(t.path("sub"))
        .args(["rcT", "libt.a", "deep/f.o"])
        .output()
        .unwrap();
    assert_success(&out, "ar");
    assert!(
        std::fs::read(t.path("sub/libt.a"))
            .unwrap()
            .starts_with(b"!<thin>\n")
    );
    let exe = t.link_to_ok("thin.out", &[&main, &t.path("sub/libt.a")], &sdk.libs());
    let oso: Vec<String> = symbol_table(&std::fs::read(&exe).unwrap())
        .into_iter()
        .filter(|s| s.n_type == 0x66)
        .map(|s| s.name)
        .collect();
    assert!(
        oso.iter()
            .any(|name| name.ends_with("sub/libt.a(deep/f.o)")),
        "{oso:?}"
    );
}

/// File-static data gets an N_STSYM in the debug map, as ld64 and ld64.lld
/// write it, and external data an N_GSYM: without the N_STSYM dsymutil
/// drops the static variable from the dSYM.
#[test]
fn the_debug_map_names_static_data() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let main = t.cc_with(
        "m.c",
        "static int svar = 5;\nint gvar = 6;\n\
         int main(void){ return svar + gvar; }\n",
        &["-g"],
    );
    let exe = t.link_to_ok("stsym.out", &[&main], &sdk.libs());
    let partial = t.link_to_ok("stsym.o", &[&main], &["-r"]);
    let (_, sections) = macho_sections(&std::fs::read(&partial).unwrap());
    assert!(sections.iter().any(|section| section.segment == "__DWARF"));
    assert!(
        !symbol_table(&std::fs::read(&partial).unwrap())
            .iter()
            .any(|symbol| symbol.n_type == 0x66),
        "a self-contained partial object must not name the original input via N_OSO"
    );
    let relinked = t.link_to_ok("stsym-relinked.out", &[&partial], &sdk.libs());
    for image in [exe, relinked] {
        let stabs: Vec<(u8, String)> = symbol_table(&std::fs::read(&image).unwrap())
            .into_iter()
            .filter(|s| s.n_type & 0xe0 != 0)
            .map(|s| (s.n_type, s.name))
            .collect();
        assert!(stabs.contains(&(0x26, "_svar".into())), "{stabs:?}");
        assert!(stabs.contains(&(0x20, "_gvar".into())), "{stabs:?}");
    }
}

#[test]
fn dead_strip_prunes_eh_frame_and_the_survivors_still_point_at_their_functions() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // main calls the LAST functions of each object so the live FDEs move,
    // and two objects' __eh_frame sections are concatenated so padding after
    // a pruned section cannot truncate the second.
    let mk = |tag: &str, first: usize, n: usize, main: bool| -> String {
        let mut asm = String::from("\t.section __TEXT,__text,regular,pure_instructions\n");
        if main {
            asm.push_str(
                "\t.globl _my_personality\n\t.p2align 2\n_my_personality:\n\tmov w0, #9\n\tret\n",
            );
        }
        for i in first..first + n {
            asm.push_str(&format!(
                "\t.globl _fn{i}\n\t.p2align 2\n_fn{i}:\n\
                 \t.cfi_startproc\n\t.cfi_personality 155, _my_personality\n\t.cfi_lsda 16, L{tag}{i}\n\
                 \tstp x29, x30, [sp, #-16]!\n\t.cfi_def_cfa_offset 16\n\tmov w0, #{i}\n\
                 \tldp x29, x30, [sp], #16\n\tret\n\t.cfi_endproc\n"
            ));
        }
        asm.push_str("\t.section __TEXT,__gcc_except_tab\n\t.p2align 2\n");
        for i in first..first + n {
            asm.push_str(&format!(
                "L{tag}{i}:\n\t.byte 255\n\t.byte 0\n\t.byte 0\n\t.byte 0\n"
            ));
        }
        if main {
            asm.push_str(
                "\t.section __TEXT,__text,regular,pure_instructions\n\
                 \t.globl _main\n\t.p2align 2\n_main:\n\tstp x29, x30, [sp, #-16]!\n\
                 \tbl _fn2\n\tbl _fn3\n\tbl _fn6\n\tbl _fn7\n\tmov w0, #42\n\
                 \tldp x29, x30, [sp], #16\n\tret\n",
            );
        }
        asm.push_str("\t.subsections_via_symbols\n");
        asm
    };
    let obj_a = t.cc("eha.S", &mk("a", 0, 4, false));
    let obj_b = t.cc("ehb.S", &mk("b", 4, 4, true));

    let mut sizes = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let exe = t.link_to_ok(
            &format!("ehp_{label}.out"),
            &[&obj_a, &obj_b],
            &sdk.with(&extra),
        );
        assert_eq!(exit_code(&exe), Some(42), "{label}: the program misbehaved");

        // Every defined symbol's address, to check what the FDEs point at.
        let mut at: HashMap<u64, String> = HashMap::new();
        for l in nm(&exe).lines() {
            let mut it = l.split_whitespace();
            let (a, _k, n) = (it.next(), it.next(), it.next());
            if let (Some(a), Some(n)) = (a, n)
                && let Ok(a) = u64::from_str_radix(a, 16)
            {
                at.entry(a).or_insert_with(|| n.to_string());
            }
        }

        let d = std::fs::read(&exe).unwrap();
        let eh = section(&d, "__eh_frame").expect("no __eh_frame in the output");
        let (eh_addr, eh_size, eh_off) = (eh.address, eh.size as usize, eh.file_offset as usize);
        sizes.push(eh_size);

        // `pc_begin` sits at +8, relative to its own address.
        let mut o = 0usize;
        let mut found: Vec<String> = Vec::new();
        let mut cies: Vec<usize> = Vec::new();
        while o + 8 <= eh_size {
            let len = le32(&d, eh_off + o) as usize;
            if len == 0 {
                break;
            }
            let cie_id = le32(&d, eh_off + o + 4);
            if cie_id == 0 {
                cies.push(o);
            } else {
                // The back-pointer is a distance from this field to the CIE.
                let target = (o + 4).checked_sub(cie_id as usize);
                assert!(
                    target.is_some_and(|t| cies.contains(&t)),
                    "{label}: the FDE at {o:#x} has a CIE pointer of {cie_id}, which \
                     lands at {target:?} — not one of the CIEs at {cies:?}"
                );
                let v = le64(&d, eh_off + o + 8);
                let pc = (eh_addr + (o as u64) + 8).wrapping_add(v);
                let name = at.get(&pc).cloned().unwrap_or_default();
                assert!(
                    !name.is_empty(),
                    "{label}: an FDE at {o:#x} points at {pc:#x}, which is not a \
                     function — a moved entry kept the addend for where it used to be"
                );
                found.push(name);
            }
            o += 4 + len;
        }
        if label == "strip" {
            found.sort();
            assert_eq!(
                found,
                vec!["_fn2", "_fn3", "_fn6", "_fn7"],
                "the surviving FDEs are not exactly those of the live functions"
            );
        }
    }
    assert!(
        sizes[1] < sizes[0],
        "-dead_strip did not shrink __eh_frame ({} -> {})",
        sizes[0],
        sizes[1]
    );
}

/// `-unexported_symbols_list` hides what it names, both in the symbol table
/// and in a dylib's export trie.
#[test]
fn unexported_symbols_list_hides_what_it_names() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();

    // 1. An executable's symbol table.
    let o = t.cc(
        "unex.c",
        "int keep_me(void){ return 1; }\n\
         int hide_me(void){ return 2; }\n\
         int main(void){ return keep_me() + hide_me() + 39; }\n",
    );
    let list = t.path("hide.txt");
    std::fs::write(&list, "_hide_me\n").unwrap();
    let list_s = list.display().to_string();
    let exe = t.link_to_ok(
        "unex.out",
        &[&o],
        &sdk.with(&["-unexported_symbols_list", &list_s]),
    );
    assert_eq!(exit_code(&exe), Some(42), "the program stopped working");

    let syms = nm(&exe);
    let class_of = |want: &str| -> String {
        syms.lines()
            .find(|l| l.split_whitespace().nth(2) == Some(want))
            .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
            .unwrap_or_default()
    };
    assert_eq!(
        class_of("_hide_me"),
        "t",
        "_hide_me is still external:\n{syms}"
    );
    assert_eq!(
        class_of("_keep_me"),
        "T",
        "_keep_me should be untouched:\n{syms}"
    );

    // 2. A dylib's export trie, which is what dyld binds against.
    let d = t.cc(
        "unexd.c",
        "int pub_fn(void){ return 1; }\nint priv_fn(void){ return 2; }\n",
    );
    let list2 = t.path("hide2.txt");
    std::fs::write(&list2, "_priv_fn\n").unwrap();
    let list2_s = list2.display().to_string();
    let dy = t.link_to_ok(
        "unex.dylib",
        &[&d],
        &sdk.with(&[
            "-dylib",
            "-install_name",
            "/tmp/unex.dylib",
            "-unexported_symbols_list",
            &list2_s,
        ]),
    );
    let r = Command::new("xcrun")
        .args(["dyld_info", "-exports"])
        .arg(&dy)
        .output();
    match r {
        Ok(r) if r.status.success() => {
            let trie = String::from_utf8_lossy(&r.stdout);
            assert!(
                trie.contains("_pub_fn"),
                "_pub_fn is not in the export trie:\n{trie}"
            );
            assert!(
                !trie.contains("_priv_fn"),
                "_priv_fn is still in the export trie:\n{trie}"
            );
        }
        _ => eprintln!("skipping the trie half: dyld_info unavailable"),
    }
}

/// `-order_file` lays the named functions out in its order, with the
/// unnamed ones behind them in input order.
#[test]
fn order_file_lays_out_functions_in_the_order_it_names() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "ord.c",
        "int alpha(int x){ return x+1; }\n\
         int beta(int x){ return x+2; }\n\
         int gamma_(int x){ return x+3; }\n\
         int delta(int x){ return x+4; }\n\
         int main(void){ return alpha(0)+beta(0)+gamma_(0)+delta(0)+32; }\n",
    );

    // The four functions, in address order.
    let layout = |exe: &Path| -> Vec<String> {
        let out = Command::new("nm").arg("-n").arg(exe).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let (_a, k, n) = (it.next()?, it.next()?, it.next()?);
                (matches!(k, "t" | "T") && ["_alpha", "_beta", "_gamma_", "_delta"].contains(&n))
                    .then(|| n.to_string())
            })
            .collect()
    };

    let plain = t.link_to_ok("ord_plain.out", &[&o], &sdk.with(&["-dead_strip"]));
    assert_eq!(
        layout(&plain),
        vec!["_alpha", "_beta", "_gamma_", "_delta"],
        "input order is not what the compiler emitted; the rest of this test \
         cannot tell ordering from chance"
    );

    // Three of the four, reversed; _alpha is left out deliberately.
    let ord = t.path("order.txt");
    std::fs::write(
        &ord,
        format!(
            "# a comment\n_delta\narm64:_gamma_\n{}:_beta\n\n",
            o.file_name().unwrap().to_str().unwrap()
        ),
    )
    .unwrap();
    let ord_s = ord.display().to_string();
    let exe = t.link_to_ok(
        "ord.out",
        &[&o],
        &sdk.with(&["-order_file", &ord_s, "-dead_strip"]),
    );
    assert_eq!(exit_code(&exe), Some(42), "the program stopped working");
    assert_eq!(
        layout(&exe),
        vec!["_delta", "_gamma_", "_beta", "_alpha"],
        "the named functions are not in the order the file gave, or the \
         unnamed one did not stay behind them"
    );
}

/// The GOT goes in __DATA_CONST with SG_READ_ONLY, apart from mutable data,
/// and a thread-local and a libc call still work with the split segments.
#[test]
fn const_data_goes_in_a_read_only_segment() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "dc.c",
        // printf is declared by hand: `cc` passes no -isysroot. The call puts
        // an entry in the GOT.
        "int printf(const char *, ...);\n\
         _Thread_local int tls_a = 1;\n\
         int mutable_[4] = {5,6,7,8};\n\
         int main(void){ tls_a += 3; printf(\"%d\\n\", mutable_[1]); return tls_a + 38; }\n",
    );
    let exe = t.link_to_ok("dc.out", &[&o], &sdk.libs());
    assert_eq!(
        exit_code(&exe),
        Some(42),
        "the program died — a fixup was probably recorded against the wrong segment"
    );

    let d = std::fs::read(&exe).unwrap();
    assert_eq!(
        load_commands(&d).len(),
        le32(&d, 16) as usize,
        "the header's command count does not match the commands"
    );
    let segs: Vec<(String, u32, Vec<String>)> = segments(&d)
        .into_iter()
        .map(|s| {
            let secs = s.sections.into_iter().map(|s| s.name).collect();
            (s.name, s.flags, secs)
        })
        .collect();

    let dc = segs.iter().find(|(n, _, _)| n == "__DATA_CONST");
    let dc = dc.unwrap_or_else(|| panic!("no __DATA_CONST segment; segments: {segs:?}"));
    assert_eq!(
        dc.1 & 0x10,
        0x10,
        "__DATA_CONST is missing SG_READ_ONLY (flags {:#x})",
        dc.1
    );
    assert!(
        dc.2.iter().any(|s| s == "__got"),
        "__got is not in __DATA_CONST: {:?}",
        dc.2
    );

    // The mutable data must NOT have been swept in with it.
    let data = segs.iter().find(|(n, _, _)| n == "__DATA");
    assert!(
        data.is_some_and(|(_, _, secs)| secs.iter().any(|s| s == "__data")),
        "__data is not in __DATA: {segs:?}"
    );
}

/// `-alias` gives an existing symbol a second external name: the same
/// address in the symbol table, and a name dlsym resolves.
#[test]
fn alias_adds_a_second_name_for_the_same_symbol() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();

    // 1. Every name in a reverse-order chain has one address.
    let real_o = t.cc("al_real.c", "int real_fn(void){ return 42; }\n");
    let main_o = t.cc(
        "al_main.c",
        "extern int alias_fn(void);\nint main(void){ return alias_fn(); }\n",
    );
    let archive = t.archive("libalias.a", &[&real_o]);
    let exe = t.link_to_ok(
        "al.out",
        &[&main_o, &archive],
        &sdk.with(&[
            "-dead_strip",
            "-alias",
            "_middle_fn",
            "_alias_fn",
            "-alias",
            "_real_fn",
            "_middle_fn",
        ]),
    );
    assert_eq!(exit_code(&exe), Some(42), "the program stopped working");
    let syms = nm(&exe);
    let addr_of = |want: &str| -> Option<String> {
        syms.lines()
            .find(|l| l.split_whitespace().nth(2) == Some(want))
            .map(|l| {
                let mut it = l.split_whitespace();
                format!("{} {}", it.next().unwrap_or(""), it.next().unwrap_or(""))
            })
    };
    let real = addr_of("_real_fn").expect("no _real_fn");
    let middle = addr_of("_middle_fn").expect("no _middle_fn");
    let alias = addr_of("_alias_fn").unwrap_or_else(|| panic!("-alias emitted nothing:\n{syms}"));
    assert_eq!(middle, real, "the intermediate alias has the wrong address");
    assert_eq!(
        alias, real,
        "the alias is not an external at the target's address"
    );

    // 2. A dylib exporting only the alias, called through dlsym.
    let d = t.cc("ald.c", "int impl_fn(void){ return 42; }\n");
    let exported = t.path("alias.exports");
    std::fs::write(&exported, "_public_fn\n").unwrap();
    let dy = t.link_to_ok(
        "al.dylib",
        &[&d],
        &sdk.with(&[
            "-dylib",
            "-install_name",
            "/tmp/al.dylib",
            "-exported_symbols_list",
            exported.to_str().unwrap(),
            "-alias",
            "_impl_fn",
            "_public_fn",
        ]),
    );
    let host = t.host_exe(
        "alhost.c",
        "#include <dlfcn.h>\n\
         int main(int argc, char **argv){\n\
           void *h = dlopen(argv[1], RTLD_NOW); if(!h) return 1;\n\
           int (*f)(void) = (int(*)(void))dlsym(h, \"public_fn\");\n\
           if(!f) return 2;\n\
           if(dlsym(h, \"impl_fn\")) return 3;\n\
           return f(); }\n",
        &["-target", ARM64, "-isysroot", &sdk.path],
    );
    let run = Command::new(&host).arg(&dy).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(42),
        "dlsym could not find the alias, or it did not reach the definition"
    );

    // 3. An alias for something the link never defined is an error.
    let (_, out) = t.link_to(
        "al_bad.out",
        &[&main_o],
        &sdk.with(&["-alias", "_nope", "_x"]),
    );
    assert!(
        !out.status.success(),
        "-alias for an undefined symbol was accepted"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("_nope"),
        "the error must name the symbol, got: {err}"
    );
}

/// A universal binary builds through the driver, which runs the linker once
/// per architecture with `-arch_multiple`, and both slices run.
#[test]
fn a_universal_binary_builds_and_both_slices_run() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let src = t.path("uni.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nint main(void){ printf(\"universal\\n\"); return 42; }\n",
    )
    .unwrap();
    let out_path = t.path("uni");
    let stage = t.linker_stage("stage");
    let cc = Command::new("xcrun")
        .arg("clang")
        .args(["-arch", "x86_64", "-arch", "arm64"])
        .arg(format!("-B{}", stage.display()))
        .arg(&src)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    if !cc.status.success() {
        let err = String::from_utf8_lossy(&cc.stderr);
        if err.contains("SDK") || err.contains("not find") {
            eprintln!("skipping: toolchain cannot build for both architectures");
            return;
        }
        panic!("universal build failed: {err}");
    }

    // Really fat, and holding both slices.
    let d = std::fs::read(&out_path).unwrap();
    let magic = be32(&d, 0);
    assert!(
        magic == 0xcafe_babe || magic == 0xcafe_babf,
        "not a universal file (magic {magic:#x})"
    );
    assert_eq!(be32(&d, 4), 2, "expected two slices");

    assert_eq!(exit_code(&out_path), Some(42), "the arm64 slice misbehaved");

    // And the other one, if this machine can (Rosetta may be absent).
    let x = Command::new("arch").arg("-x86_64").arg(&out_path).output();
    match x {
        Ok(x) if x.status.code() == Some(42) => {}
        Ok(x) => eprintln!(
            "note: the x86_64 slice did not run ({:?}); Rosetta may be unavailable",
            x.status.code()
        ),
        Err(_) => eprintln!("note: `arch` unavailable, x86_64 slice not exercised"),
    }
}

/// `__unwind_info` is sized for the entries that survive dead stripping,
/// and exceptions still work afterwards.
#[test]
fn unwind_info_is_sized_for_the_functions_that_survive() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    if !have_clangxx() {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let Some(sdk) = Sdk::find() else {
        return;
    };
    let t = Md::new();
    // Many unreachable functions, each with unwind info.
    let mut prog = String::from("#include <stdexcept>\n#include <string>\n");
    for i in 0..60 {
        prog.push_str(&format!(
            "std::string dead{i}(int x){{ std::string s(\"d{i}\"); if(x>0) throw std::runtime_error(s); return s; }}\n"
        ));
    }
    prog.push_str(
        "int main(){ int c = 0;\n\
           try { throw std::runtime_error(\"x\"); } catch (const std::exception &) { c++; }\n\
           return c == 1 ? 42 : 1; }\n",
    );
    let obj = t.cxx_with("uw.cpp", &prog, &["-isysroot", &sdk.path, "-O1"]);

    let mut sizes = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let exe = t.link_to_ok(
            &format!("uw_{label}.out"),
            &[&obj],
            &sdk.with(&[&extra[..], &["-lc++"]].concat()),
        );
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "{label}: throwing failed — the unwind table may be sized wrong"
        );
        sizes.push(section_size(&exe, "__unwind_info"));
    }
    assert!(sizes[0] > 0, "no __unwind_info at all");
    assert!(
        sizes[1] < sizes[0],
        "-dead_strip removed functions but __unwind_info kept their room \
         ({} -> {})",
        sizes[0],
        sizes[1]
    );
}

/// Identical C strings from different objects collapse onto one copy, and
/// every reference still prints the right text.
#[test]
fn identical_c_strings_are_merged_across_objects() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let a = t.cc(
        "cs_a.c",
        "int puts(const char*);\n\
         int fa(void){ return puts(\"shared-string-here\") + puts(\"only-in-a\"); }\n",
    );
    let b = t.cc(
        "cs_b.c",
        "int puts(const char*);\n\
         int fb(void){ return puts(\"shared-string-here\") + puts(\"only-in-b\"); }\n",
    );
    let m = t.cc(
        "cs_m.c",
        "int fa(void); int fb(void);\n\
         int main(void){ fa(); fb(); return 42; }\n",
    );
    let exe = t.link_to_ok("cs.out", &[&a, &b, &m], &sdk.with(&["-dead_strip"]));

    let result = run(&exe);
    assert_eq!(result.status.code(), Some(42), "the program misbehaved");
    let text = String::from_utf8_lossy(&result.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        vec![
            "shared-string-here",
            "only-in-a",
            "shared-string-here",
            "only-in-b"
        ],
        "a merged string reference reached the wrong bytes"
    );

    // And the duplicate is really gone from the section.
    let d = std::fs::read(&exe).unwrap();
    let cstring = macho_sections(&d)
        .1
        .into_iter()
        .rfind(|s| s.name == "__cstring")
        .expect("no __cstring section");
    let fo = cstring.file_offset as usize;
    let body = &d[fo..fo + cstring.size as usize];
    let occurrences = body
        .windows(b"shared-string-here".len())
        .filter(|w| *w == b"shared-string-here")
        .count();
    assert_eq!(
        occurrences, 1,
        "the shared string is still stored {occurrences} times"
    );
}

/// LC_LOAD_DYLIB records each dependency's own versions: from LC_ID_DYLIB
/// for a dylib, and from the FIRST document of a multi-document .tbd.
#[test]
fn load_commands_record_each_dependency_s_own_versions() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();

    let core = t.cc("dv_core.c", "int core_calc(int x){ return x + 22; }\n");
    let dylib = t.link_to_ok(
        "libdvcore.dylib",
        &[&core],
        &sdk.with(&[
            "-dylib",
            "-install_name",
            "@rpath/libdvcore.dylib",
            "-compatibility_version",
            "2.0",
            "-current_version",
            "3.4.5",
        ]),
    );

    let m = t.cc(
        "dv_main.c",
        "int core_calc(int);\nint main(void){ return core_calc(20); }\n",
    );
    let dir = dylib.parent().unwrap().display().to_string();
    let exe = t.link_to_ok(
        "dv.out",
        &[&m],
        &sdk.with(&["-L", &dir, "-ldvcore", "-rpath", "@executable_path"]),
    );

    let deps: Vec<DylibCommand> = dylib_commands(&std::fs::read(&exe).unwrap())
        .into_iter()
        .filter(|c| c.cmd == LC_LOAD_DYLIB || c.cmd == LC_LOAD_WEAK_DYLIB)
        .collect();
    let core_dep = deps
        .iter()
        .find(|c| c.name.contains("libdvcore"))
        .expect("no LC_LOAD_DYLIB for the dependency");
    // 2.0.0 and 3.4.5 in Mach-O's packed form.
    assert_eq!(
        (core_dep.compat, core_dep.current),
        (0x0002_0000, 0x0003_0405),
        "the dependency's own versions were not recorded"
    );

    // libSystem's stub states a current version and no compatibility
    // version, which means 1.0.0.
    let sys = deps
        .iter()
        .find(|c| c.name.contains("libSystem"))
        .expect("no LC_LOAD_DYLIB for libSystem");
    assert_eq!(
        sys.compat, 0x0001_0000,
        "libSystem's compatibility version should be 1.0.0"
    );
    assert!(
        sys.current > 0x0001_0000,
        "libSystem's current version looks like a default, not the stub's: {:#x}",
        sys.current
    );
}

/// `-x` drops local symbols but keeps the debug map for the symbols that
/// stay, as ld64.lld does, so dsymutil still finds the object; each kept
/// N_FUN still ends where its function does.
#[test]
fn discarding_locals_keeps_the_debug_map_for_kept_symbols() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return;
    }
    let sdk = Sdk::or_stand_in();
    let t = Md::new();
    let main = t.cc_with(
        "x.c",
        "static int s(int x){ return x * 3; }\n\
         int pub(int x){ return s(x) + 1; }\n\
         int main(void){ return pub(2); }\n",
        &["-g", "-O0"],
    );
    let stabs = |flags: &[&str], name: &str| -> Vec<(u8, String, u64)> {
        let image = t.link_to_ok(name, &[&main], &sdk.with(flags));
        symbol_table(&std::fs::read(image).unwrap())
            .into_iter()
            .filter(|s| s.n_type & 0xe0 != 0 || s.name == "_s")
            .map(|s| (s.n_type, s.name, s.n_value))
            .collect()
    };
    let size_after = |stabs: &[(u8, String, u64)], name: &str| {
        let at = (stabs.iter())
            .position(|(n_type, n, _)| *n_type == 0x24 && n == name)
            .unwrap_or_else(|| panic!("no N_FUN for {name}: {stabs:?}"));
        stabs[at + 1].2
    };
    let full = stabs(&[], "full.out");
    let discarded = stabs(&["-x"], "x.out");
    assert!(
        discarded
            .iter()
            .any(|(t, n, _)| *t == 0x66 && n.ends_with("x.o")),
        "no N_OSO: {discarded:?}"
    );
    assert!(
        !discarded.iter().any(|(_, n, _)| n == "_s"),
        "-x kept the local: {discarded:?}"
    );
    for name in ["_pub", "_main"] {
        assert_eq!(
            size_after(&full, name),
            size_after(&discarded, name),
            "{name}: {discarded:?}"
        );
    }
}
