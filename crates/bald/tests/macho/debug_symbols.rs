//! Mach-O backend tests: debug symbols.

use bald_test_support_base::fs::make_file_link;
use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// A `-g` link produces a debug map, not a copy of the DWARF.
///
/// ld64 does not put debug info in the linked image. It emits stabs naming
/// each object (N_OSO) and the source it came from (N_SO), with an N_FUN pair
/// per function giving the address it was linked at, and the debugger reads
/// DWARF out of the objects on demand. `dsymutil` consumes the same map to
/// build a .dSYM.
///
/// bald copied the __DWARF sections into the output instead. Debugging
/// happened to work, but the image was nearly twice the size it should be
/// (33 KB against ld64's 17 KB for a two-line program), the sections landed
/// in __DATA while still naming __DWARF — "does not match segment" — and
/// dsymutil had nothing to read at all.
///
/// Checked three ways, because the map can be well-formed and still useless:
/// the stabs are there, lldb resolves a breakpoint to a source line through
/// them, and dsymutil builds a .dSYM with a line table.
#[test]
fn a_debug_build_gets_a_debug_map_instead_of_embedded_dwarf() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let src = t.path("dbg.c");
    std::fs::write(
        &src,
        "int helper(int x){ return x*3; }\nint main(void){ return helper(14); }\n",
    )
    .unwrap();
    let obj = t.path("dbg.o");
    let cc = Command::new("clang")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-isysroot",
            &sdk,
            "-g",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let (exe, out) = t.link_to("dbg.out", &[&obj], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "the program misbehaved");

    // 1. No DWARF in the image, and the stabs that replace it are present.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let (mut symoff, mut nsyms, mut stroff) = (0usize, 0usize, 0usize);
    let mut dwarf_sects = 0;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 2 {
            symoff = u32::from_le_bytes(d[off + 8..off + 12].try_into().unwrap()) as usize;
            nsyms = u32::from_le_bytes(d[off + 12..off + 16].try_into().unwrap()) as usize;
            stroff = u32::from_le_bytes(d[off + 16..off + 20].try_into().unwrap()) as usize;
        }
        if cmd == 0x19 {
            let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
            for i in 0..n {
                let p = off + 72 + i * 80;
                let seg = String::from_utf8_lossy(&d[p + 16..p + 32]);
                if seg.trim_end_matches('\0') == "__DWARF" {
                    dwarf_sects += 1;
                }
            }
        }
        off += csz;
    }
    assert_eq!(
        dwarf_sects, 0,
        "__DWARF was copied into the image instead of being mapped"
    );

    let mut stabs: Vec<(u8, String)> = Vec::new();
    for i in 0..nsyms {
        let e = symoff + i * 16;
        let strx = u32::from_le_bytes(d[e..e + 4].try_into().unwrap()) as usize;
        let n_type = d[e + 4];
        if n_type & 0xe0 != 0 {
            let start = stroff + strx;
            let end = start + d[start..].iter().position(|&b| b == 0).unwrap();
            stabs.push((n_type, String::from_utf8_lossy(&d[start..end]).into_owned()));
        }
    }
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
        assert!(
            r.status.success(),
            "dsymutil: {}",
            String::from_utf8_lossy(&r.stderr)
        );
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
/// at its own function.
///
/// The section holds no symbols, so it cannot be cut into atoms the way code
/// and data are, and it is rooted whole — every FDE an input contributed
/// survived even when its function did not. That was 97 KB on a dead-stripped
/// Rust link against ld64's 32 KB, the largest single difference left.
///
/// Pruning means MOVING the entries that survive, and two things then have to
/// be repaired. An FDE's back-pointer to its CIE is a distance, so it must be
/// recomputed. And every pointer in the section is a difference against its
/// own address — `pc_begin` is `func - .`, which the assembler emits as
/// -(offset of the field within the section) — so the addends have to shift
/// with the entry.
///
/// Missing the second one is not a link error and not a crash at startup. The
/// FDE is present, well-formed, and reachable; it simply resolves against
/// where it used to be. The program runs until something unwinds and then the
/// unwinder cannot find a frame for a function that plainly has one. So this
/// checks where each surviving FDE POINTS, not just that the section shrank.
///
/// Written in assembly because on arm64 macOS a C++ program produces no
/// `__eh_frame` at all — compact unwind encodes those frames — and only
/// `.cfi_personality` forces the DWARF form.
#[test]
fn dead_strip_prunes_eh_frame_and_the_survivors_still_point_at_their_functions() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // Two objects, because the repairs differ in what exposes them.
    //
    // Which functions survive is the whole point: if the live FDEs came first
    // they would not move, and nothing that makes moving safe would be
    // exercised — the first version of this test called _fn0.._fn2 and passed
    // with every repair reverted. So main calls the LAST three of each object.
    //
    // And two objects rather than one because their __eh_frame sections are
    // CONCATENATED. A pruned section whose size is no longer a multiple of
    // the alignment gets zero padding after it, which reads as a zero length
    // — the end of the table — truncating everything the second object
    // contributed.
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
    let obj_a = t.cc_for("arm64-apple-macos11", "eha.S", &mk("a", 0, 4, false));
    let obj_b = t.cc_for("arm64-apple-macos11", "ehb.S", &mk("b", 4, 4, true));
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // (__eh_frame address, size, file offset) from the section headers.
    let eh_of = |d: &[u8]| -> Option<(u64, usize, usize)> {
        let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        let mut off = 32usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == 0x19 {
                let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
                for i in 0..n {
                    let p = off + 72 + i * 80;
                    if d[p..p + 10] == *b"__eh_frame" {
                        return Some((
                            u64::from_le_bytes(d[p + 32..p + 40].try_into().unwrap()),
                            u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap()) as usize,
                            u32::from_le_bytes(d[p + 48..p + 52].try_into().unwrap()) as usize,
                        ));
                    }
                }
            }
            off += csz;
        }
        None
    };

    let mut sizes = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("ehp_{label}.out"), &[&obj_a, &obj_b], &args);
        assert!(
            out.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must run");
        assert_eq!(
            run.status.code(),
            Some(42),
            "{label}: the program misbehaved"
        );

        // Every defined symbol's address, to check what the FDEs point at.
        let syms = nm(&exe);
        let mut at: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
        for l in syms.lines() {
            let mut it = l.split_whitespace();
            let (a, _k, n) = (it.next(), it.next(), it.next());
            if let (Some(a), Some(n)) = (a, n)
                && let Ok(a) = u64::from_str_radix(a, 16)
            {
                at.entry(a).or_insert_with(|| n.to_string());
            }
        }

        let d = std::fs::read(&exe).unwrap();
        let (eh_addr, eh_size, eh_off) = eh_of(&d).expect("no __eh_frame in the output");
        sizes.push(eh_size);

        // Walk the entries. `pc_begin` sits at +8 and is stored relative to
        // its own address, so the function is `section + offset + 8 + value`.
        let mut o = 0usize;
        let mut found: Vec<String> = Vec::new();
        let mut cies: Vec<usize> = Vec::new();
        while o + 8 <= eh_size {
            let len =
                u32::from_le_bytes(d[eh_off + o..eh_off + o + 4].try_into().unwrap()) as usize;
            if len == 0 {
                break;
            }
            let cie_id = u32::from_le_bytes(d[eh_off + o + 4..eh_off + o + 8].try_into().unwrap());
            if cie_id == 0 {
                cies.push(o);
            } else {
                // The back-pointer is a DISTANCE from this field to the CIE,
                // so removing entries between them changes it. Landing
                // anywhere but a CIE means the unwinder reads a frame
                // description out of the middle of something else.
                let target = (o + 4).checked_sub(cie_id as usize);
                assert!(
                    target.is_some_and(|t| cies.contains(&t)),
                    "{label}: the FDE at {o:#x} has a CIE pointer of {cie_id}, which                      lands at {target:?} — not one of the CIEs at {cies:?}"
                );
            }
            if cie_id != 0 {
                let v = i64::from_le_bytes(d[eh_off + o + 8..eh_off + o + 16].try_into().unwrap());
                let pc = (eh_addr + (o as u64) + 8).wrapping_add(v as u64);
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
                vec![
                    "_fn2".to_string(),
                    "_fn3".to_string(),
                    "_fn6".to_string(),
                    "_fn7".to_string()
                ],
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

/// `-unexported_symbols_list` hides the names it lists.
///
/// The mirror of `-exported_symbols_list`, and it was consumed and discarded
/// — so a link asking for a symbol to be hidden exported it anyway, in the
/// symbol table and in a dylib's export trie both. That is the same class of
/// silent no-op as the export list, which looked implemented because it
/// filtered the trie while `nm -g` still showed everything.
///
/// Checked in both places, because they are separate mechanisms: the trie is
/// what dyld binds against, the symbol table is what everything else reads.
#[test]
fn unexported_symbols_list_hides_what_it_names() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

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
    let args: Vec<&str> = ["-unexported_symbols_list", &list_s]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("unex.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "the program stopped working");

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

    // 2. A dylib's export trie, which is the separate half.
    let d = t.cc(
        "unexd.c",
        "int pub_fn(void){ return 1; }\nint priv_fn(void){ return 2; }\n",
    );
    let list2 = t.path("hide2.txt");
    std::fs::write(&list2, "_priv_fn\n").unwrap();
    let list2_s = list2.display().to_string();
    let args: Vec<&str> = [
        "-dylib",
        "-install_name",
        "/tmp/unex.dylib",
        "-unexported_symbols_list",
        &list2_s,
    ]
    .iter()
    .copied()
    .chain(libs.iter().copied())
    .collect();
    let (dy, out) = t.link_to("unex.dylib", &[&d], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Read the TRIE, not the symbol table: `nm -g` reads the latter, which
    // the filter above already cleaned, so it cannot tell whether the trie
    // was filtered at all. dyld binds against the trie.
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

/// `-order_file` lays functions out in the order it names.
///
/// Consumed and discarded before, so a link asking for a particular layout
/// got input order. The point of the flag is startup: naming the functions a
/// launch actually runs puts them on the same few pages instead of scattered
/// across the image, and a project that measured its launch to produce the
/// file got nothing for it.
///
/// Both halves matter. The named functions come out in the order given, and
/// the ones NOT named keep input order behind them — an implementation that
/// merely grouped the listed symbols together, or that reordered everything,
/// would pass a check on only one of those.
#[test]
fn order_file_lays_out_functions_in_the_order_it_names() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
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
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib"), "-dead_strip"];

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

    let (plain, out) = t.link_to("ord_plain.out", &[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        layout(&plain),
        vec!["_alpha", "_beta", "_gamma_", "_delta"],
        "input order is not what the compiler emitted; the rest of this test \
         cannot tell ordering from chance"
    );

    // Three of the four, reversed. _alpha is left out deliberately.
    let ord = t.path("order.txt");
    std::fs::write(&ord, "# a comment\n_delta\narm64:_gamma_\nfoo.o:_beta\n\n").unwrap();
    let ord_s = ord.display().to_string();
    let args: Vec<&str> = ["-order_file", &ord_s]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("ord.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42), "the program stopped working");
    assert_eq!(
        layout(&exe),
        vec!["_delta", "_gamma_", "_beta", "_alpha"],
        "the named functions are not in the order the file gave, or the \
         unnamed one did not stay behind them"
    );
}

/// The GOT and friends go in __DATA_CONST, which dyld makes read-only.
///
/// bald emitted everything writable into one __DATA. The pointers dyld fixes
/// up at load time and nothing touches afterwards — the GOT above all —
/// belong in a segment carrying SG_READ_ONLY, which dyld drops write
/// permission on once the fixups are applied. Without it a bald-linked image
/// leaves a writable GOT for the life of the process, which is strictly
/// weaker than what the same objects get from any other linker.
///
/// Also checks a thread-local and a runtime call in the same image. Splitting
/// the segment means a fixup now names one of SEVERAL data segments, and
/// every consumer that turned a (segment, offset) pair back into an address
/// had to stop assuming there was only one. The ones that were missed did not
/// fail to link — they wrote a plausible address in the wrong segment, and
/// the program died at runtime.
#[test]
fn const_data_goes_in_a_read_only_segment() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "dc.c",
        // printf is declared by hand: the compile helper passes no -isysroot,
        // so a system header would not be found. The call is what puts an
        // entry in the GOT, which is the section this test is about.
        "int printf(const char *, ...);\n\
         _Thread_local int tls_a = 1;\n\
         int mutable_[4] = {5,6,7,8};\n\
         int main(void){ tls_a += 3; printf(\"%d\\n\", mutable_[1]); return tls_a + 38; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let (exe, out) = t.link_to("dc.out", &[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "the program died — a fixup was probably recorded against the wrong segment"
    );

    // Walk the segment commands: name, flags, and which sections each holds.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut segs: Vec<(String, u32, Vec<String>)> = Vec::new();
    let mut cmd_count = 0usize;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        cmd_count += 1;
        if cmd == 0x19 {
            let name = String::from_utf8_lossy(&d[off + 8..off + 24])
                .trim_end_matches('\0')
                .to_string();
            let flags = u32::from_le_bytes(d[off + 68..off + 72].try_into().unwrap());
            let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
            let secs = (0..n)
                .map(|i| {
                    let p = off + 72 + i * 80;
                    String::from_utf8_lossy(&d[p..p + 16])
                        .trim_end_matches('\0')
                        .to_string()
                })
                .collect();
            segs.push((name, flags, secs));
        }
        off += csz;
    }
    assert_eq!(
        cmd_count, ncmds,
        "the header's command count does not match the commands"
    );

    let dc = segs.iter().find(|(n, _, _)| n == "__DATA_CONST");
    let dc = dc.unwrap_or_else(|| panic!("no __DATA_CONST segment; segments: {segs:?}"));
    // SG_READ_ONLY is the entire point: without it the segment is just
    // another writable one under a different name.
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

/// `-alias` gives an existing symbol a second external name.
///
/// Used to publish a compatibility name for a function without emitting the
/// code twice. bald refused the flag, so a project needing one could not be
/// linked at all.
///
/// The symbol table half is not enough on its own: two entries at the same
/// address prove nothing about whether the name actually resolves. So this
/// also builds a dylib, looks the ALIAS up with dlsym, and calls it.
#[test]
fn alias_adds_a_second_name_for_the_same_symbol() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // 1. Every name in a reverse-order chain has one address.
    let real_o = t.cc("al_real.c", "int real_fn(void){ return 42; }\n");
    let main_o = t.cc(
        "al_main.c",
        "extern int alias_fn(void);\nint main(void){ return alias_fn(); }\n",
    );
    let archive = t.path("libalias.a");
    let ar = Command::new("ar")
        .args(["crus"])
        .arg(&archive)
        .arg(&real_o)
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );
    let args: Vec<&str> = [
        "-dead_strip",
        "-alias",
        "_middle_fn",
        "_alias_fn",
        "-alias",
        "_real_fn",
        "_middle_fn",
    ]
    .iter()
    .copied()
    .chain(libs.iter().copied())
    .collect();
    let (exe, out) = t.link_to("al.out", &[&main_o, &archive], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42), "the program stopped working");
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

    // 2. It resolves. A dylib exporting only the alias, called through dlsym.
    let d = t.cc("ald.c", "int impl_fn(void){ return 42; }\n");
    let exported = t.path("alias.exports");
    std::fs::write(&exported, "_public_fn\n").unwrap();
    let args: Vec<&str> = [
        "-dylib",
        "-install_name",
        "/tmp/al.dylib",
        "-exported_symbols_list",
        exported.to_str().unwrap(),
        "-alias",
        "_impl_fn",
        "_public_fn",
    ]
    .iter()
    .copied()
    .chain(libs.iter().copied())
    .collect();
    let (dy, out) = t.link_to("al.dylib", &[&d], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let host_src = t.path("alhost.c");
    std::fs::write(
        &host_src,
        "#include <dlfcn.h>\n\
         int main(int argc, char **argv){\n\
           void *h = dlopen(argv[1], RTLD_NOW); if(!h) return 1;\n\
           int (*f)(void) = (int(*)(void))dlsym(h, \"public_fn\");\n\
           if(!f) return 2;\n\
           if(dlsym(h, \"impl_fn\")) return 3;\n\
           return f(); }\n",
    )
    .unwrap();
    let host = t.path("alhost");
    let cc = Command::new("clang")
        .args(["-target", "arm64-apple-macos11", "-isysroot", &sdk])
        .arg(&host_src)
        .arg("-o")
        .arg(&host)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let run = Command::new(&host).arg(&dy).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(42),
        "dlsym could not find the alias, or it did not reach the definition"
    );

    // 3. An alias for something the link never defined is a command-line
    // mistake, not a symbol to quietly leave out.
    let args: Vec<&str> = ["-alias", "_nope", "_x"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (_, out) = t.link_to("al_bad.out", &[&main_o], &args);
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

/// A universal binary builds through the driver, and both slices run.
///
/// The linker never produces a fat file itself: `clang -arch x86_64 -arch
/// arm64` runs the linker ONCE PER ARCHITECTURE and lipo's the results. So
/// "bald cannot emit universal binaries" was never the gap it looked like —
/// but the driver passes `-arch_multiple` on exactly these links and on no
/// others, and bald rejected it, which failed the whole build.
///
/// That flag is why this test drives clang rather than bald: an audit of
/// flags on single-architecture links cannot see it, and neither could I.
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

    // -B points clang's linker search at a directory holding `ld` -> bald.
    let stage = t.path("stage");
    std::fs::create_dir_all(&stage).unwrap();
    for n in ["ld", "ld.lld"] {
        let link = stage.join(n);
        let _ = std::fs::remove_file(&link);
        make_file_link(env!("CARGO_BIN_EXE_bald"), &link).unwrap();
    }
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
    let magic = u32::from_be_bytes(d[0..4].try_into().unwrap());
    assert!(
        magic == 0xcafe_babe || magic == 0xcafe_babf,
        "not a universal file (magic {magic:#x})"
    );
    let nfat = u32::from_be_bytes(d[4..8].try_into().unwrap());
    assert_eq!(nfat, 2, "expected two slices");

    // The native one runs.
    let run = Command::new(&out_path)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42), "the arm64 slice misbehaved");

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

/// `__unwind_info` is sized for the entries it will hold, not for every
/// record the inputs offered.
///
/// The section is sized before layout and filled afterwards, and the writer
/// already drops an entry whose function was dead-stripped. Counting every
/// compact-unwind record therefore reserved space for functions that would
/// not be there, and left it as padding: 18 KB on a Rust link against ld64's
/// 6 KB, nearly all of it nothing at all.
///
/// Checked by comparing the section against the same link WITHOUT
/// -dead_strip. Stripping removes functions, so it must remove their unwind
/// entries too — a section that does not shrink is one sized from the wrong
/// count. Exceptions still have to work afterwards, which is the half that
/// says the reservation is not merely smaller but correct.
#[test]
fn unwind_info_is_sized_for_the_functions_that_survive() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    if Command::new("clang++")
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let src = t.path("uw.cpp");
    // Many unreachable functions, each with unwind info, so there is a real
    // difference between "records offered" and "entries kept".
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
    std::fs::write(&src, &prog).unwrap();
    let obj = t.path("uw.o");
    let cc = Command::new("clang++")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-isysroot",
            &sdk,
            "-O1",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "clang++: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let libs = ["-lc++", "-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let uw_size = |exe: &Path| -> u64 {
        let d = std::fs::read(exe).unwrap();
        let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        let mut off = 32usize;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == 0x19 {
                let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
                for i in 0..n {
                    let p = off + 72 + i * 80;
                    if d[p..p + 13] == *b"__unwind_info" {
                        return u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap());
                    }
                }
            }
            off += csz;
        }
        0
    };

    let mut sizes = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("uw_{label}.out"), &[&obj], &args);
        assert!(
            out.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must run");
        assert_eq!(
            run.status.code(),
            Some(42),
            "{label}: throwing failed — the unwind table may be sized wrong"
        );
        sizes.push(uw_size(&exe));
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

/// Identical C strings from different objects collapse onto one copy.
///
/// Sharing string literals is what the S_CSTRING_LITERALS section type MEANS,
/// and ld64 has always done it; bald emitted every object's copy. On a
/// dead-stripped Rust link that was 14.5 KB against ld64's 6.7 KB, the same
/// messages arriving from many objects.
///
/// It works by cutting a `__cstring` section at its NUL boundaries — it
/// carries no symbols to cut at — and then folding atoms with identical bytes
/// onto one, which is the same mechanism ICF already uses.
///
/// Both halves are checked. The section has to shrink, and every string still
/// has to print: a fold that pointed a reference at the wrong atom would give
/// a smaller section and the wrong text, which no size check would catch.
#[test]
fn identical_c_strings_are_merged_across_objects() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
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
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib"), "-dead_strip"];
    let (exe, out) = t.link_to("cs.out", &[&a, &b, &m], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Every string still prints, and the shared one prints twice — once per
    // caller, both reaching the single copy.
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42), "the program misbehaved");
    let text = String::from_utf8_lossy(&run.stdout);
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
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut cstring: Option<(usize, usize)> = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x19 {
            let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
            for i in 0..n {
                let p = off + 72 + i * 80;
                if d[p..p + 9] == *b"__cstring" {
                    let size = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap()) as usize;
                    let fo = u32::from_le_bytes(d[p + 48..p + 52].try_into().unwrap()) as usize;
                    cstring = Some((fo, size));
                }
            }
        }
        off += csz;
    }
    let (fo, size) = cstring.expect("no __cstring section");
    let body = &d[fo..fo + size];
    let occurrences = body
        .windows(b"shared-string-here".len())
        .filter(|w| *w == b"shared-string-here")
        .count();
    assert_eq!(
        occurrences, 1,
        "the shared string is still stored {occurrences} times"
    );
}

/// LC_LOAD_DYLIB records the DEPENDENCY's versions, not 1.0.0.
///
/// dyld refuses at load time to satisfy a reference with a library whose
/// compatibility version is lower than what the client recorded. bald wrote
/// 1.0.0 for every dependency, which silently disables that check for every
/// versioned library in the system.
///
/// Both sources are checked. A real dylib states its versions in LC_ID_DYLIB.
/// A text stub states them as YAML — and a .tbd holds one document per
/// library it re-exports, so they have to be read from the FIRST document:
/// libSystem's own document declares no compatibility version at all while a
/// later one declares 0, and reading the first match anywhere recorded 0.0.0
/// for libSystem, which tells dyld to accept any version of it.
#[test]
fn load_commands_record_each_dependency_s_own_versions() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // A dependency with versions of its own.
    let core = t.cc("dv_core.c", "int core_calc(int x){ return x + 22; }\n");
    let args: Vec<&str> = [
        "-dylib",
        "-install_name",
        "@rpath/libdvcore.dylib",
        "-compatibility_version",
        "2.0",
        "-current_version",
        "3.4.5",
    ]
    .iter()
    .copied()
    .chain(libs.iter().copied())
    .collect();
    let (dylib, out) = t.link_to("libdvcore.dylib", &[&core], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A client of it.
    let m = t.cc(
        "dv_main.c",
        "int core_calc(int);\nint main(void){ return core_calc(20); }\n",
    );
    let dir = dylib.parent().unwrap().display().to_string();
    let args: Vec<&str> = ["-L", &dir, "-ldvcore", "-rpath", "@executable_path"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("dv.out", &[&m], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Every LC_LOAD_DYLIB: name and the two versions.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut deps: Vec<(String, u32, u32)> = Vec::new();
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB
        if cmd == 0xc || cmd == 0x8000_0018 {
            let noff = u32::from_le_bytes(d[off + 8..off + 12].try_into().unwrap()) as usize;
            // dylib_command: cmd, cmdsize, name_off, timestamp,
            // current_version, compatibility_version — in that order.
            let current = u32::from_le_bytes(d[off + 16..off + 20].try_into().unwrap());
            let compat = u32::from_le_bytes(d[off + 20..off + 24].try_into().unwrap());
            let start = off + noff;
            let end = start + d[start..off + csz].iter().position(|&b| b == 0).unwrap();
            deps.push((
                String::from_utf8_lossy(&d[start..end]).into_owned(),
                compat,
                current,
            ));
        }
        off += csz;
    }

    let core_dep = deps
        .iter()
        .find(|(n, _, _)| n.contains("libdvcore"))
        .expect("no LC_LOAD_DYLIB for the dependency");
    // 2.0.0 and 3.4.5 in Mach-O's packed form.
    assert_eq!(
        (core_dep.1, core_dep.2),
        (0x0002_0000, 0x0003_0405),
        "the dependency's own versions were not recorded"
    );

    // And the text-stub path: libSystem states a current version and no
    // compatibility version, which means 1.0.0.
    let sys = deps
        .iter()
        .find(|(n, _, _)| n.contains("libSystem"))
        .expect("no LC_LOAD_DYLIB for libSystem");
    assert_eq!(
        sys.1, 0x0001_0000,
        "libSystem's compatibility version should be 1.0.0"
    );
    assert!(
        sys.2 > 0x0001_0000,
        "libSystem's current version looks like a default, not the stub's: {:#x}",
        sys.2
    );
}
