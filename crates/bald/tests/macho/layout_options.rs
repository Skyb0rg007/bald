//! Mach-O backend tests: layout options.

use bald_test_support_macho::image::{
    LC_ID_DYLIB, Segment, dylib_commands, le32, macho_sections, read_at_vmaddr, section,
    section_size, segments,
};
use bald_test_support_macho::macho::{
    ARM64, Md, Sdk, assert_success, can_execute_macho, exit_code, exports_text, have_arm64_clang,
    have_clangxx, have_tools, ld64, native_sdk, nm, nm_has, objdump_d, sym_addr,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// The SDK, or where there is none a stand-in: these tests check the image
/// everywhere and run it where the host can.
fn link_sdk() -> Option<Sdk> {
    if !have_tools() {
        eprintln!("skipping: arm64 toolchain unavailable");
        return None;
    }
    Some(Sdk::or_stand_in())
}

/// `exe` exits with `want`, where this host can run it.
fn check_exit(exe: &Path, want: i32) {
    if can_execute_macho() {
        assert_eq!(exit_code(exe), Some(want));
    }
}

/// Where the branch at `at` ends up: through a `b`/`bl`, then through the
/// `adrp`/`add`/`br x16` thunk it lands on, if any.
fn arm64_branch_destination(image: &[u8], at: u64) -> u64 {
    let word = |at: u64| le32(&read_at_vmaddr(image, at, 4).unwrap(), 0);
    let branch = word(at);
    assert_eq!(branch & 0x7c00_0000, 0x1400_0000, "no branch at {at:#x}");
    let target = at.wrapping_add_signed((i64::from(branch << 6) as i32 as i64) >> 4);
    let (adrp, add, br) = (word(target), word(target + 4), word(target + 8));
    if adrp & 0x9f00_001f != 0x9000_0010 || br != 0xd61f_0200 {
        return target;
    }
    let pages = (((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3) as i64;
    let page = (target & !0xfff).wrapping_add_signed((pages << 43) >> 31);
    page + u64::from((add >> 10) & 0xfff)
}

/// Branches farther than 128 MiB, across a large zerofill section, go
/// through `adrp`/`add`/`br` thunks placed after the calling function, one
/// per target; a call to an import reaches its stub through one too.
#[test]
fn arm64_far_branches_go_through_thunks() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let object = t.cc(
        "far.s",
        r"
.text
.globl _main
.p2align 2
_main:
  bl _far
  bl _far
  mov w0, #0
  ret
.zerofill __DATA,__bss,_gap,0x8000000
.section __FAR,__text,regular,pure_instructions
.globl _far
.p2align 2
_far:
  bl _puts
  b _main
.subsections_via_symbols
",
    );
    let exe = t.link_to_ok("far.out", &[&object], &sdk.libs());
    let image = std::fs::read(&exe).unwrap();
    let main = sym_addr(&exe, "_main");
    let far = sym_addr(&exe, "_far");
    let stubs = section(&image, "__stubs").unwrap().address;
    assert!(far - main > 1 << 27, "the test needs a far branch");
    assert_eq!(arm64_branch_destination(&image, main), far);
    assert_eq!(arm64_branch_destination(&image, main + 4), far);
    assert_eq!(
        le32(&read_at_vmaddr(&image, main, 4).unwrap(), 0) - 1,
        le32(&read_at_vmaddr(&image, main + 4, 4).unwrap(), 0),
        "the two calls to _far share a thunk"
    );
    assert_eq!(arm64_branch_destination(&image, far), stubs);
    assert_eq!(arm64_branch_destination(&image, far + 4), main);
}

/// A 16-byte literal pool whose header claims byte alignment still lands
/// 16-byte aligned, as ld64 aligns each literal naturally: the 128-bit load
/// of it links and its target is aligned.
#[test]
fn under_aligned_literal16_sections_are_naturally_aligned() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let object = t.cc(
        "lit.s",
        r#"
.section __TEXT,__cstring,cstring_literals
Ls1: .asciz "abc"
.section __TEXT,__literal16,16byte_literals
.p2align 0
L16a: .quad 1, 2
.text
.globl _main
.p2align 2
_main:
  adrp x0, L16a@PAGE
  ldr q0, [x0, L16a@PAGEOFF]
  mov w0, #0
  ret
"#,
    );
    let exe = t.link_to_ok("lit.out", &[&object], &sdk.libs());
    let image = std::fs::read(&exe).unwrap();
    let literals = section(&image, "__literal16").unwrap().address;
    assert_eq!(literals % 16, 0, "__literal16 at {literals:#x}");
}

/// A global marked referenced dynamically (`n_desc` 0x10) is a dead-strip
/// root and keeps the mark in the output, so `strip` keeps it, as in ld64
/// and ld64.lld.
#[test]
fn dead_strip_keeps_symbols_referenced_dynamically() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let object = t.cc(
        "dynamic.s",
        ".globl _main, _rd, _plain\n.text\n_main: ret\n_rd: ret\n_plain: ret\n\
         .desc _rd, 0x10\n.subsections_via_symbols\n",
    );
    for (label, flags) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let exe = t.link_to_ok(&format!("{label}.out"), &[&object], &sdk.with(&flags));
        let symbols = bald_test_support_macho::macho::nm_with(&["-m"], &exe);
        assert!(
            symbols
                .lines()
                .any(|line| line.contains("[referenced dynamically]") && line.ends_with(" _rd")),
            "{label}:\n{symbols}"
        );
        assert_eq!(
            symbols.lines().any(|line| line.ends_with(" _plain")),
            label == "plain",
            "{label}:\n{symbols}"
        );
    }
}

/// -dead_strip keeps a `live_support` atom that refers to something live,
/// and through it what it refers to, as ld64 does; one that refers only to
/// dead code goes.
#[test]
fn dead_strip_keeps_live_support_atoms_that_refer_to_live_code() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let object = t.cc(
        "support.s",
        r"
.text
.globl _main
.p2align 2
_main: ret
.globl _deadfn
_deadfn: ret
_kept_by_support: ret
.section __DATA,__ls,regular,live_support
_ls: .quad _main
  .quad _kept_by_support
_ls2: .quad _deadfn
.subsections_via_symbols
",
    );
    let exe = t.link_to_ok("support.out", &[&object], &sdk.with(&["-dead_strip"]));
    let symbols = nm(&exe);
    for kept in ["_ls", "_kept_by_support", "_main"] {
        assert!(
            symbols
                .lines()
                .any(|line| line.ends_with(&format!(" {kept}"))),
            "{kept} was stripped:\n{symbols}"
        );
    }
    for dropped in ["_ls2", "_deadfn"] {
        assert!(
            !symbols
                .lines()
                .any(|line| line.ends_with(&format!(" {dropped}"))),
            "{dropped} survived:\n{symbols}"
        );
    }
}

/// -dead_strip removes unreachable code but keeps the exception tables,
/// which only the unwind records reach.
#[test]
fn dead_strip_removes_unreachable_code_and_keeps_exceptions() {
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
    let obj = t.cxx_with(
        "ds.cpp",
        "#include <stdexcept>\n\
         // Big enough that its removal is unambiguous in __text.\n\
         int never_called(int x){ int a=x; for(int i=0;i<64;i++) a=a*31+i; return a; }\n\
         int also_never(int x){ int a=x; for(int i=0;i<64;i++) a=a*17+i; return a; }\n\
         static void thrower(int x){ if (x>0) throw std::runtime_error(\"x\"); }\n\
         int main(){ int c=0;\n\
           try { thrower(1); } catch (const std::exception &) { c++; }\n\
           return c == 1 ? 42 : 1; }\n",
        &["-isysroot", &sdk.path, "-O1"],
    );

    let mut text = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let exe = t.link_to_ok(
            &format!("ds_{label}.out"),
            &[&obj],
            &sdk.with(&[&extra[..], &["-lc++"]].concat()),
        );
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "{label}: the program misbehaved (exceptions broken by stripping?)"
        );
        text.push(section_size(&exe, "__text"));
        if label == "strip" {
            for dead in ["_never_called", "_also_never"] {
                assert!(
                    !nm_has(&exe, dead),
                    "-dead_strip kept {dead}:\n{}",
                    nm(&exe)
                );
            }
        }
    }
    assert!(
        text[1] < text[0],
        "-dead_strip did not shrink __text ({} -> {}); rooting the unwind \
         sections for propagation makes every function reachable",
        text[0],
        text[1]
    );
}

/// Data cut into atoms keeps every `symbol + offset` reference on the same
/// bytes: a small ARM64_RELOC_ADDEND must not be renumbered as a section
/// index, and an adrp/add pair's field holds no target.
#[test]
fn data_atoms_keep_offset_references_pointing_at_the_right_bytes() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // `take(blob+2)` materialises `symbol + 2` through an adrp/add pair. Two
    // functions and two `__const` symbols so both sections really split.
    let src = "static const volatile char blob[32] =\n\
           {0,11,22,33,44,55,66,77,88,99,1,2,3,4,5,6,7,8,9,10,\n\
            11,12,13,14,15,16,17,18,19,20,21,22};\n\
         static const volatile long tail[4] = {900,901,902,903};\n\
         __attribute__((noinline)) static int take(const volatile char *p){ return *p; }\n\
         int helper(int x){ int a=x; for(int i=0;i<9;i++) a=a*31+i; return a; }\n\
         int main(void){\n\
           if (take(blob+2) != 22) return 1;\n\
           if (take(blob+3) != 33) return 2;\n\
           if (tail[3] != 903) return 3;\n\
           if (helper(0) == 12345678) return 4;\n\
           return 42; }\n";
    for arch in [ARM64, "x86_64-apple-macos11"] {
        let obj = t.compile(
            &["clang", "-target", arch],
            &format!("da_{arch}.c"),
            src,
            &["-isysroot", &sdk.path, "-O2"],
        );
        // -dead_strip is what turns atom splitting on.
        let exe = t.link_to_ok(
            &format!("da_{arch}.out"),
            &[&obj],
            &sdk.with(&["-dead_strip"]),
        );
        if !arch.starts_with("arm64") {
            continue; // linked, but this host cannot run it
        }
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "{arch}: a constant read through `symbol + offset` came back wrong \
             after __const was cut into atoms"
        );
    }
}

/// An undefined symbol in a bundle is a link error unless `-undefined
/// dynamic_lookup` defers it to load time, as for Python extensions.
#[test]
fn undefined_symbols_in_a_bundle_are_an_error_unless_dynamic_lookup() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let plug = t.cc(
        "plug.c",
        "extern int host_provides(int);\n\
         int plugin_entry(void){ return host_provides(20) + 2; }\n",
    );

    let (_, out) = t.link_to("strict.bundle", &[&plug], &sdk.with(&["-bundle"]));
    assert!(
        !out.status.success(),
        "an undefined symbol in a bundle linked silently; it will fail at dlopen instead"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("host_provides"),
        "the error must name the symbol, got: {err}"
    );

    let bundle = t.link_to_ok(
        "dyn.bundle",
        &[&plug],
        &sdk.with(&["-bundle", "-undefined", "dynamic_lookup"]),
    );

    // A host that defines the symbol, loads the bundle, and calls into it.
    let host = t.host_exe(
        "host.c",
        "#include <dlfcn.h>\n\
         int host_provides(int x){ return x*2; }\n\
         int main(int argc, char **argv){\n\
           void *h = dlopen(argv[1], RTLD_NOW); if(!h) return 1;\n\
           int (*f)(void) = (int(*)(void))dlsym(h, \"plugin_entry\");\n\
           if(!f) return 2;\n\
           return f(); }\n",
        &["-target", ARM64, "-isysroot", &sdk.path],
    );
    let run = Command::new(&host).arg(&bundle).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(42),
        "the dynamic-lookup symbol did not bind to the loader's definition"
    );
}

/// `-compatibility_version` and `-current_version` reach LC_ID_DYLIB in the
/// packed 16.8.8 encoding, and a value that does not fit is refused.
#[test]
fn dylib_versions_are_recorded_and_validated() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("v.c", "int lib_fn(void){ return 7; }\n");
    let exe = t.link_to_ok(
        "libv.dylib",
        &[&o],
        &sdk.with(&[
            "-dylib",
            "-install_name",
            "/tmp/libv.dylib",
            "-compatibility_version",
            "2.3",
            "-current_version",
            "4.5.6",
        ]),
    );

    let found = dylib_commands(&std::fs::read(&exe).unwrap())
        .into_iter()
        .rfind(|c| c.cmd == LC_ID_DYLIB)
        .map(|c| (c.current, c.compat));
    // 4.5.6 -> 0x00040506, 2.3.0 -> 0x00020300
    assert_eq!(
        found,
        Some((0x0004_0506, 0x0002_0300)),
        "LC_ID_DYLIB versions"
    );

    for bad in ["1.0.256", "70000.0", "nope", "1.2.3.4"] {
        let (_, out) = t.link_to(
            &format!("bad{bad}.dylib"),
            &[&o],
            &sdk.with(&[
                "-dylib",
                "-install_name",
                "/tmp/x.dylib",
                "-current_version",
                bad,
            ]),
        );
        assert!(!out.status.success(), "-current_version {bad} was accepted");
    }
}

/// Mach-O flags beginning with `-m` are not ELF `-m<emulation>` flags, and
/// invalid values reach their own error.
#[test]
fn macho_flags_starting_with_m_are_not_read_as_emulations() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("m.c", "int main(void){ return 42; }\n");
    let map = t.path("m.map");
    let map = map.to_str().unwrap();
    for extra in [vec!["-multiply_defined", "suppress"], vec!["-map", map]] {
        let exe = t.link_to_ok(
            &format!("m{}.out", extra[0].len()),
            &[&o],
            &sdk.with(&extra),
        );
        check_exit(&exe, 42);
    }

    let exe = t.link_to_ok(
        "max-common-align.out",
        &[&o],
        &sdk.with(&["-max_default_common_align", "8"]),
    );
    check_exit(&exe, 42);
    let (_, out) = t.link_to(
        "bad-common-align.out",
        &[&o],
        &sdk.with(&["-max_default_common_align", "bad!"]),
    );
    assert!(
        !out.status.success(),
        "an invalid alignment cap was accepted"
    );
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        error.contains("-max_default_common_align")
            && error.contains("expected a hexadecimal number")
            && !error.contains("unsupported emulation"),
        "{error}"
    );
}

/// `-dependency_info` writes (opcode, NUL-terminated path) records: 0x00 the
/// linker version, 0x10 an input, 0x40 the output.
#[test]
fn dependency_info_records_the_inputs_and_the_output() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("dep.c", "int main(void){ return 42; }\n");
    let dep = t.path("dep.info");
    let dep_s = dep.display().to_string();
    let exe = t.link_to_ok("dep.out", &[&o], &sdk.with(&["-dependency_info", &dep_s]));

    let raw = std::fs::read(&dep).expect("-dependency_info wrote no file");
    let mut recs: Vec<(u8, String)> = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let op = raw[i];
        let end = raw[i + 1..]
            .iter()
            .position(|&b| b == 0)
            .expect("unterminated record")
            + i
            + 1;
        recs.push((op, String::from_utf8_lossy(&raw[i + 1..end]).into_owned()));
        i = end + 1;
    }
    assert_eq!(
        recs.first().map(|r| r.0),
        Some(0x00),
        "first record is the linker version"
    );
    assert!(
        recs[0].1.starts_with("bald "),
        "version record: {}",
        recs[0].1
    );
    assert!(
        recs.iter()
            .any(|(op, p)| *op == 0x10 && p.ends_with("dep.o")),
        "the object input is not listed: {recs:?}"
    );
    assert!(
        recs.iter()
            .any(|(op, p)| *op == 0x40 && p == &exe.display().to_string()),
        "the output is not listed: {recs:?}"
    );
}

/// `-exported_symbols_list` makes the unlisted symbols LOCAL in the symbol
/// table, `__mh_execute_header` included, not merely absent from the trie.
#[test]
fn exported_symbols_list_demotes_everything_else_to_local() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "ex.c",
        "int keep_me(void){ return 1; }\n\
         int hide_me(void){ return 2; }\n\
         int main(void){ return keep_me() + hide_me() + 39; }\n",
    );
    let list = t.path("exports.txt");
    std::fs::write(&list, "_main\n_keep_me\n").unwrap();
    let list_s = list.display().to_string();
    let exe = t.link_to_ok(
        "ex.out",
        &[&o],
        &sdk.with(&["-exported_symbols_list", &list_s]),
    );
    assert_eq!(exit_code(&exe), Some(42), "the program stopped working");

    // Defined symbols and their nm class, ignoring undefined imports.
    let syms = nm(&exe);
    let mut defined: Vec<(String, String)> = syms
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (_addr, kind, name) = (it.next()?, it.next()?, it.next()?);
            (kind != "U").then(|| (name.to_string(), kind.to_string()))
        })
        .collect();
    defined.sort();
    let want: Vec<(String, String)> = [
        ("__mh_execute_header", "t"),
        ("_hide_me", "t"),
        ("_keep_me", "T"),
        ("_main", "T"),
    ]
    .iter()
    .map(|(n, k)| (n.to_string(), k.to_string()))
    .collect();
    assert_eq!(defined, want, "uppercase means still external:\n{syms}");
}

/// `-sectcreate <seg> <sect> <file>` embeds a file's bytes (how a tool carries
/// its Info.plist), a new segment gets its own `-segprot`, and bad input is
/// refused.
#[test]
fn sectcreate_embeds_a_file_as_a_section() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("sc.c", "int main(void){ return 42; }\n");
    let plist = t.path("Info.plist");
    let body = "<?xml version=\"1.0\"?><plist><dict><key>CFBundleIdentifier</key>\
                <string>com.example.tool</string></dict></plist>";
    std::fs::write(&plist, body).unwrap();
    let plist_s = plist.display().to_string();

    let exe = t.link_to_ok(
        "sc.out",
        &[&o],
        &sdk.with(&["-sectcreate", "__TEXT", "__info_plist", &plist_s]),
    );
    assert_eq!(exit_code(&exe), Some(42), "the program stopped working");

    let d = std::fs::read(&exe).unwrap();
    let mut found: Option<(usize, usize, String)> = None;
    for seg in segments(&d) {
        for s in seg.sections.iter().filter(|s| s.name == "__info_plist") {
            assert_eq!(s.segment, seg.name, "section names a segment it is not in");
            found = Some((s.file_offset as usize, s.size as usize, s.segment.clone()));
        }
    }
    let (foff, size, seg) = found.expect("__info_plist is not in the output");
    assert_eq!(seg, "__TEXT");
    assert_eq!(size, body.len(), "section size");
    assert_eq!(
        &d[foff..foff + size],
        body.as_bytes(),
        "the contents did not survive"
    );

    // A segment bald does not otherwise emit gets one of its own.
    let custom = t.link_to_ok(
        "sc_custom.out",
        &[&o],
        &sdk.with(&[
            "-sectcreate",
            "__CUSTOM",
            "__blob",
            &plist_s,
            "-segprot",
            "__CUSTOM",
            "r",
            "r",
        ]),
    );
    assert_eq!(
        exit_code(&custom),
        Some(42),
        "a custom segment broke the program"
    );

    let custom_segments: Vec<Segment> = segments(&std::fs::read(&custom).unwrap())
        .into_iter()
        .filter(|s| s.name == "__CUSTOM")
        .collect();
    for s in custom_segments.iter().flat_map(|seg| &seg.sections) {
        assert_eq!(
            s.segment, "__CUSTOM",
            "the section names a segment it is not in"
        );
    }
    let seg = custom_segments
        .last()
        .expect("no __CUSTOM segment was emitted");
    let secs: Vec<&str> = seg.sections.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(secs, vec!["__blob"], "__CUSTOM holds the wrong sections");
    // -segprot asked for read-only; the default for a data segment is rw.
    assert_eq!(
        (seg.maxprot, seg.initprot),
        (1, 1),
        "-segprot did not set the protections"
    );

    // A protection that is not r/w/x is a mistake, not something to ignore.
    let (_, out) = t.link_to(
        "sc_badprot.out",
        &[&o],
        &sdk.with(&["-segprot", "__DATA", "rq", "r"]),
    );
    assert!(!out.status.success(), "-segprot rq was accepted");

    // A missing file fails before anything is written.
    let (_, out) = t.link_to(
        "sc_missing.out",
        &[&o],
        &sdk.with(&["-sectcreate", "__TEXT", "__x", "/nonexistent/nope"]),
    );
    assert!(
        !out.status.success(),
        "a missing -sectcreate file was accepted"
    );
}

/// `-sectalign` raises a section's alignment; under-aligning is the direction
/// that breaks programs.
#[test]
fn sectalign_raises_a_sections_alignment() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("sa.c", "int main(void){ return 42; }\n");
    let text_addr =
        |exe: &Path| section(&std::fs::read(exe).unwrap(), "__text").map_or(0, |s| s.address);

    let plain = t.link_to_ok("sa_plain.out", &[&o], &sdk.libs());
    let before = text_addr(&plain);

    // Both spellings ld64 accepts for the same value: it reads hexadecimal.
    for spelling in ["0x4000", "4000"] {
        let exe = t.link_to_ok(
            &format!("sa_{spelling}.out"),
            &[&o],
            &sdk.with(&["-sectalign", "__TEXT", "__text", spelling]),
        );
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "{spelling}: the program stopped working"
        );
        let after = text_addr(&exe);
        assert_ne!(after, before, "{spelling}: -sectalign changed nothing");
        assert_eq!(
            after % 0x4000,
            0,
            "{spelling}: __text at {after:#x} is not 16K-aligned"
        );
    }

    let (_, out) = t.link_to(
        "sa_bad.out",
        &[&o],
        &sdk.with(&["-sectalign", "__TEXT", "__text", "3"]),
    );
    assert!(!out.status.success(), "-sectalign 3 was accepted");
}

/// Sections aligned past 2^15 (`aligned(65536)`, `aligned(1 << 20)`) are
/// placed at their alignment, as ld64.lld places them, not capped.
#[test]
fn large_section_alignments_are_honoured() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "big.c",
        "int pre = 1;\n\
         __attribute__((aligned(65536))) int x[4] = {1, 2, 3, 4};\n\
         __attribute__((aligned(1 << 20))) char page[16] = \"abc\";\n\
         int main(void) { return x[0] + page[0]; }\n",
    );
    let exe = t.link_to_ok("big.out", &[&o], &sdk.libs());
    assert_eq!(sym_addr(&exe, "_x") % 0x1_0000, 0, "_x is not 64K-aligned");
    assert_eq!(
        sym_addr(&exe, "_page") % 0x10_0000,
        0,
        "_page is not 1M-aligned"
    );
    check_exit(&exe, 1 + i32::from(b'a'));
}

/// Alignment padding is not malformed input: with `__const` and `__data`
/// aligned to 2^28, the image passes 512 MiB though its contents are a few
/// bytes, and ld64.lld links it with `_ro` at 0x110000000 and `_page` at
/// 0x120000000. The alignments are patched into a small object, where
/// clang's own would carry the padding in the file. That padding is not
/// written.
#[test]
fn alignment_padding_does_not_count_as_image_contents() {
    if !have_arm64_clang() {
        eprintln!("skipping: no arm64 Mach-O clang");
        return;
    }
    let t = Md::new();
    let o = t.cc_for(
        "arm64-apple-macos11",
        "al28.c",
        "const int ro[4] = {1, 2, 3, 4};\nint page[4] = {5};\n\
         int main(void) { return ro[1] + page[0]; }\n",
    );
    let mut bytes = std::fs::read(&o).unwrap();
    for name in [&b"__const\0"[..], b"__data\0"] {
        // section_64: align follows the names, address, size and offset.
        let header = (bytes.windows(name.len()))
            .position(|n| n == name)
            .expect("no section header");
        bytes[header + 52..header + 56].copy_from_slice(&28u32.to_le_bytes());
    }
    let patched = t.path("al28.o");
    std::fs::write(&patched, bytes).unwrap();
    let exe = t.link_to_ok(
        "al28.out",
        &[&patched],
        &["-arch", "arm64", "-static", "-e", "_main"],
    );
    assert_eq!(sym_addr(&exe, "_ro"), 0x1_1000_0000);
    assert_eq!(sym_addr(&exe, "_page"), 0x1_2000_0000);
    // The padding is left as holes, as in ld64.lld's output: the file is
    // over 512 MiB but takes a few MiB of disk (the code signature's page
    // hashes are 4 MiB).
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(&exe).unwrap();
        assert!(metadata.len() > 512 << 20, "{}", metadata.len());
        assert!(
            metadata.blocks() * 512 < 64 << 20,
            "{} blocks",
            metadata.blocks()
        );
    }
    std::fs::remove_file(&exe).unwrap();
}

/// -dead_strip keeps a personality routine that only a CIE in `__eh_frame`
/// names. Written in assembly so the personality is defined in the link.
#[test]
fn dead_strip_keeps_a_personality_routine_named_only_by_eh_frame() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // .cfi_personality puts the routine in the CIE and nowhere else; the LSDA
    // and frame setup keep the unwind info in DWARF form.
    let o = t.cc(
        "pers.S",
        "\t.section __TEXT,__text,regular,pure_instructions\n\
         \t.globl _my_personality\n\
         \t.p2align 2\n\
         _my_personality:\n\
         \tmov w0, #9\n\
         \tret\n\
         \t.globl _worker\n\
         \t.p2align 2\n\
         _worker:\n\
         \t.cfi_startproc\n\
         \t.cfi_personality 155, _my_personality\n\
         \t.cfi_lsda 16, Lexception0\n\
         \tstp x29, x30, [sp, #-16]!\n\
         \t.cfi_def_cfa_offset 16\n\
         \tmov w0, #42\n\
         \tldp x29, x30, [sp], #16\n\
         \tret\n\
         \t.cfi_endproc\n\
         \t.section __TEXT,__gcc_except_tab\n\
         \t.p2align 2\n\
         Lexception0:\n\
         \t.byte 255\n\
         \t.byte 0\n\
         \t.byte 0\n\
         \t.section __TEXT,__text,regular,pure_instructions\n\
         \t.globl _main\n\
         \t.p2align 2\n\
         _main:\n\
         \tb _worker\n\
         \t.subsections_via_symbols\n",
    );
    let exe = t.link_to_ok("pers.out", &[&o], &sdk.with(&["-dead_strip"]));
    assert_eq!(exit_code(&exe), Some(42), "the program misbehaved");
    assert!(
        nm_has(&exe, "_my_personality"),
        "-dead_strip dropped the personality routine; unwinding will call \
         address zero:\n{}",
        nm(&exe)
    );
}

/// A small ARM64_RELOC_ADDEND must not make its section unsplittable: its
/// `r_symbolnum` is the addend, not a section index. `take(blob + 1)` forces
/// an addend of 1, and `never_called` is last so it does not share an atom
/// with the section-start anchor.
#[test]
fn a_small_addend_does_not_pin_its_whole_section() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let obj = t.cc_with(
        "pin.c",
        "static const volatile char blob[8] = {0,11,22,33,44,55,66,77};\n\
         __attribute__((noinline)) static int take(const volatile char *p){ return *p; }\n\
         int main(void){ return take(blob+1) + 31; }\n\
         int never_called(int x){ int a=x; for(int i=0;i<64;i++) a=a*31+i; return a; }\n",
        &["-isysroot", &sdk.path, "-O2"],
    );

    // The premise: the object carries an ARM64_RELOC_ADDEND (type 10) of 1.
    let raw = std::fs::read(&obj).unwrap();
    let has_addend_1 = macho_sections(&raw).1.iter().any(|s| {
        (0..s.nreloc as usize).any(|k| {
            let info = le32(&raw, s.reloff as usize + k * 8 + 4);
            let r_type = (info >> 28) & 0xf;
            let r_extern = (info >> 27) & 1;
            let symnum = info & 0x00ff_ffff;
            r_type == 10 && r_extern == 0 && symnum == 1
        })
    });
    assert!(
        has_addend_1,
        "the test object carries no ARM64_RELOC_ADDEND of 1; it proves nothing"
    );

    let exe = t.link_to_ok("pin.out", &[&obj], &sdk.with(&["-dead_strip"]));
    assert_eq!(exit_code(&exe), Some(42), "the program misbehaved");
    assert!(
        !nm_has(&exe, "_never_called"),
        "-dead_strip kept _never_called: an addend of 1 was read as a section \
         index and pinned __text as a single atom\n{}",
        nm(&exe)
    );
}

/// `-headerpad_max_install_names` reserves room for install_name_tool to
/// grow an install name; without it the rewrite must fail, or this test
/// proves nothing.
#[test]
fn headerpad_max_install_names_leaves_room_to_rewrite_an_install_name() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    if Command::new("install_name_tool").output().is_err() {
        eprintln!("skipping: install_name_tool unavailable");
        return;
    }
    let Some(sdk) = Sdk::find() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("hp.c", "int f(void){ return 42; }\n");
    const LONG: &str =
        "/a/very/long/replacement/path/that/is/much/longer/than/the/original/libx.dylib";

    let link = |name: &str, pad: bool| -> PathBuf {
        let mut args: Vec<&str> = vec!["-dylib", "-install_name", "/tmp/libx.dylib"];
        if pad {
            args.push("-headerpad_max_install_names");
        }
        t.link_to_ok(name, &[&o], &sdk.with(&args))
    };
    let rename = |dylib: &Path| {
        Command::new("install_name_tool")
            .args(["-id", LONG])
            .arg(dylib)
            .output()
            .unwrap()
    };

    let plain = link("hp_plain.dylib", false);
    assert!(
        !rename(&plain).status.success(),
        "install_name_tool grew an install name with no reserved padding; \
         this test can no longer tell whether the padding is there"
    );

    let padded = link("hp_padded.dylib", true);
    let r = rename(&padded);
    assert_success(&r, "install_name_tool could not rewrite the install name");
    let id = Command::new("otool")
        .arg("-D")
        .arg(&padded)
        .output()
        .unwrap();
    let id = String::from_utf8_lossy(&id.stdout);
    assert!(id.contains(LONG), "the install name did not change:\n{id}");
}

/// `-headerpad <size>` is hexadecimal, as in ld64, and the default is 32.
#[test]
fn headerpad_size_is_hexadecimal() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc("hx.c", "int main(void){ return 42; }\n");

    // Bytes between the end of the load commands and the first section.
    let pad_of = |exe: &Path| -> u64 {
        let d = std::fs::read(exe).unwrap();
        let sizeofcmds = le32(&d, 20) as u64;
        let first = macho_sections(&d)
            .1
            .iter()
            .map(|s| s.file_offset as u64)
            .filter(|&fo| fo != 0)
            .min()
            .unwrap_or(u64::MAX);
        first - 32 - sizeofcmds
    };

    for (spelling, want) in [("0x100", 256u64), ("100", 256), ("20", 32)] {
        let exe = t.link_to_ok(
            &format!("hx_{spelling}.out"),
            &[&o],
            &sdk.with(&["-headerpad", spelling]),
        );
        assert_eq!(pad_of(&exe), want, "-headerpad {spelling}");
        assert_eq!(
            exit_code(&exe),
            Some(42),
            "-headerpad {spelling} broke the program"
        );
    }

    let deflt = t.link_to_ok("hx_default.out", &[&o], &sdk.libs());
    assert_eq!(
        pad_of(&deflt),
        32,
        "the default headerpad does not match ld64's"
    );

    let (_, out) = t.link_to("hx_bad.out", &[&o], &sdk.with(&["-headerpad", "zz"]));
    assert!(!out.status.success(), "-headerpad zz was accepted");
}

fn dead_strip_run(t: &Md, sdk: &Sdk, objects: &[&Path], want: i32) -> PathBuf {
    let exe = t.link_ok(objects, &sdk.with(&["-dead_strip"]));
    check_exit(&exe, want);
    exe
}

/// Dead stripping keeps only the copy of a weak function that resolution
/// chose.
#[test]
fn dead_strip_keeps_only_the_chosen_weak_copy() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let first = t.cc(
        "first.c",
        "__attribute__((weak, noinline)) int f(void){ return 0x12; }",
    );
    let second = t.cc(
        "second.c",
        "__attribute__((weak, noinline)) int f(void){ return 0x5678; }\n\
         __attribute__((noinline)) int g(void){ return f(); }",
    );
    let main = t.cc("main.c", "int g(void); int main(void){ return g(); }");
    let exe = dead_strip_run(&t, &sdk, &[&main, &first, &second], 0x12);
    let text = objdump_d(&exe);
    assert!(
        !text.contains("#0x5678"),
        "the unchosen weak copy survived dead stripping:\n{text}"
    );
}

/// A public weak copy makes the chosen definition an export root, even when
/// the chosen copy started hidden. Losing copies must not become roots.
#[test]
fn dead_strip_dylib_roots_follow_weak_resolution() {
    if !have_tools() {
        return;
    }
    for (arch, target, first_body, second_body, first_bytes, second_bytes) in [
        (
            "arm64",
            ARM64,
            "mov w0, #11\nret",
            "mov w0, #22\nret",
            vec![0x60, 0x01, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
            vec![0xc0, 0x02, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6],
        ),
        (
            "x86_64",
            "x86_64-apple-macos11",
            "movl $11, %eax\nretq",
            "movl $22, %eax\nretq",
            vec![0xb8, 11, 0, 0, 0, 0xc3],
            vec![0xb8, 22, 0, 0, 0, 0xc3],
        ),
    ] {
        let t = Md::new();
        for (kind, visibility) in [
            (
                "private",
                ".weak_definition _answer\n.private_extern _answer",
            ),
            ("auto-hidden", ".weak_def_can_be_hidden _answer"),
            ("public", ".weak_definition _answer"),
        ] {
            let first = t.cc_for(target, "first.S", &format!(
                ".text\n.globl _answer\n{visibility}\n_answer:\n{first_body}\n.subsections_via_symbols\n"
            ));
            let second = t.cc_for(target, "second.S", &format!(
                ".text\n.globl _answer\n.weak_definition _answer\n_answer:\n{second_body}\n.subsections_via_symbols\n"
            ));
            for reverse in [false, true] {
                let (objects, expected) = if reverse {
                    ([second.as_path(), first.as_path()], &second_bytes)
                } else {
                    ([first.as_path(), second.as_path()], &first_bytes)
                };
                let flags = [
                    "-arch",
                    arch,
                    "-dylib",
                    "-dead_strip",
                    "-platform_version",
                    "macos",
                    "11.0",
                    "11.0",
                ];
                let image = t.link_to_ok("weak-roots.dylib", &objects, &flags);
                let exports = exports_text(&image);
                assert!(
                    exports.contains("_answer [weak_def]"),
                    "{kind}, {reverse}: {exports}"
                );
                let data = std::fs::read(&image).unwrap();
                assert_eq!(
                    read_at_vmaddr(&data, sym_addr(&image, "_answer"), expected.len()).as_ref(),
                    Some(expected)
                );
                assert_eq!(
                    section_size(&image, "__text"),
                    expected.len() as u64,
                    "losing copy survived: {kind}, {reverse}"
                );
                let reference = t.path("reference.dylib");
                let result = Command::new(ld64())
                    .args(flags)
                    .args(objects)
                    .arg("-o")
                    .arg(&reference)
                    .output()
                    .unwrap();
                assert_success(&result, "ld64 weak roots");
                assert!(exports_text(&reference).contains("_answer [weak_def]"));
                let reference_data = std::fs::read(&reference).unwrap();
                assert_eq!(
                    read_at_vmaddr(
                        &reference_data,
                        sym_addr(&reference, "_answer"),
                        expected.len()
                    )
                    .as_ref(),
                    Some(expected)
                );
            }
        }
    }
}

/// ARM64_RELOC_ADDEND carries the next relocation's addend where a
/// section-based relocation keeps its section number; liveness must not read
/// an addend of 3 as the third atom.
#[test]
fn dead_strip_does_not_read_addends_as_sections() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let asm = t.cc(
        "addend.S",
        "    .section __TEXT,__text,regular,pure_instructions\n\
         \x20   .globl _live\n    .p2align 2\n_live:\n\
         \x20   adrp x0, _table@PAGE+3\n    add x0, x0, _table@PAGEOFF+3\n\
         \x20   ldrb w0, [x0]\n    ret\n\
         \x20   .globl _dead_a\n    .p2align 2\n_dead_a:\n    mov w0, #0x6666\n    ret\n\
         \x20   .globl _dead_b\n    .p2align 2\n_dead_b:\n    mov w0, #0x7777\n    ret\n\
         \x20   .section __TEXT,__const\n    .globl _table\n_table:\n\
         \x20   .byte 1, 2, 3, 29, 5\n    .subsections_via_symbols\n",
    );
    let main = t.cc("main.c", "int live(void); int main(void){ return live(); }");
    let exe = dead_strip_run(&t, &sdk, &[&main, &asm], 29);
    let text = objdump_d(&exe);
    for marker in ["#0x6666", "#0x7777"] {
        assert!(!text.contains(marker), "{marker} survived:\n{text}");
    }
}

/// A common definition nothing live names is stripped, as ld64 strips it;
/// one that is named stays.
#[test]
fn dead_strip_drops_unreferenced_commons() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let commons = t.cc(
        "commons.S",
        "    .comm _used_common, 4, 2\n    .comm _unused_common, 64, 3\n",
    );
    let main = t.cc(
        "main.c",
        "extern int used_common;\n\
         int main(void){ used_common = 5; return used_common + 1; }",
    );
    let exe = dead_strip_run(&t, &sdk, &[&main, &commons], 6);
    let symbols = nm(&exe);
    assert!(symbols.contains("_used_common"), "{symbols}");
    assert!(!symbols.contains("_unused_common"), "{symbols}");
}

/// At `-O1` and above ld64 folds identical functions no other image can
/// see: local and hidden functions, and auto-hidden weak definitions. An
/// exported function keeps its own address, and `-no_deduplicate` folds
/// nothing.
#[test]
fn optimized_links_deduplicate_unobservable_functions() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let mut functions = String::from("    .section __TEXT,__text,regular,pure_instructions\n");
    for (name, hidden) in [("_h1", false), ("_h2", false), ("_h3", true), ("_h4", true)] {
        let directive = if hidden {
            ".weak_def_can_be_hidden"
        } else {
            ".weak_definition"
        };
        functions.push_str(&format!(
            "    .globl {name}\n    {directive} {name}\n    .p2align 2\n{name}:\n\
             \x20   mov w8, #9\n    madd w0, w0, w8, w8\n    ret\n"
        ));
    }
    // Hidden functions are not exported either, so they fold too.
    for name in ["_p1", "_p2"] {
        functions.push_str(&format!(
            "    .globl {name}\n    .private_extern {name}\n    .p2align 2\n{name}:\n\
             \x20   mov w8, #11\n    madd w0, w0, w8, w8\n    ret\n"
        ));
    }
    functions.push_str("    .subsections_via_symbols\n");
    let functions = t.cc("functions.S", &functions);
    let main = t.cc(
        "main.c",
        "int h1(int), h2(int), h3(int), h4(int), p1(int), p2(int);\n\
         int main(int c, char **v){ (void)v;\n\
           return h1(c) + h2(c) + h3(c) + h4(c) == 72 && p1(c) + p2(c) == 44 ? 0 : 1; }",
    );
    for (flags, folded) in [
        (vec!["-O2"], true),
        (vec!["-O2", "-no_deduplicate"], false),
        (vec![], false),
    ] {
        let exe = t.link_ok(&[&main, &functions], &sdk.with(&flags));
        check_exit(&exe, 0);
        let address = |name: &str| sym_addr(&exe, name);
        assert_ne!(address("_h1"), address("_h2"), "{flags:?}");
        assert_eq!(address("_h3") == address("_h4"), folded, "{flags:?}");
        assert_eq!(address("_p1") == address("_p2"), folded, "{flags:?}");
    }
}

/// Assembly defining weak functions `(name, hidden, value)` returning `value`.
fn weak_functions(functions: &[(&str, bool, u32)]) -> String {
    let mut source = String::from("    .section __TEXT,__text,regular,pure_instructions\n");
    for &(name, hidden, value) in functions {
        let directive = if hidden {
            ".weak_def_can_be_hidden"
        } else {
            ".weak_definition"
        };
        source.push_str(&format!(
            "    .globl {name}\n    {directive} {name}\n    .p2align 2\n{name}:\n\
             \x20   mov w0, #{value:#x}\n    ret\n"
        ));
    }
    source + "    .subsections_via_symbols\n"
}

/// Without dead stripping, ld64 still discards the weak copies resolution
/// did not choose.
#[test]
fn unchosen_weak_copies_are_discarded_without_dead_stripping() {
    let Some(sdk) = link_sdk() else {
        return;
    };
    let t = Md::new();
    let first = t.cc("first.S", &weak_functions(&[("_w", false, 0x12)]));
    let second = t.cc("second.S", &weak_functions(&[("_w", false, 0x5678)]));
    let main = t.cc("main.c", "int w(void); int main(void){ return w(); }");
    let exe = t.link_ok(&[&main, &first, &second], &sdk.libs());
    check_exit(&exe, 0x12);
    let text = objdump_d(&exe);
    assert!(
        !text.contains("#0x5678"),
        "the unchosen copy was placed:\n{text}"
    );
}

/// When a fold class's representative is a discarded weak copy, a live
/// member takes its place rather than every call branching to zero.
#[test]
fn folds_survive_their_representative_being_discarded() {
    // Only running the program shows where the calls went.
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    // The chosen `_k` differs from the second object's copy, which is
    // identical to `_j`: the class is {second's `_k`, `_j`}.
    let first = t.cc("first.S", &weak_functions(&[("_k", true, 1)]));
    let second = t.cc(
        "second.S",
        &weak_functions(&[("_k", true, 2), ("_j", true, 2)]),
    );
    let main = t.cc(
        "main.c",
        "int k(void), j(void); int main(void){ return k() * 10 + j(); }",
    );
    let exe = t.link_ok(&[&main, &first, &second], &sdk.with(&["-O2"]));
    assert_eq!(exit_code(&exe), Some(12));
}

/// Zerofill takes no file space, as with ld64 and lld: a segment's file
/// size stops at its initialised data, the next segment's data follows it
/// in the file, and __LINKEDIT follows the last. A 1 GiB `__bss` costs
/// nothing on disk, and the pointers after it, rebased classically or
/// chained, land in the right place.
#[test]
fn zerofill_takes_no_file_space() {
    if !bald_test_support_macho::macho::have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "bss.s",
        ".text\n.p2align 2\n.globl _f\n_f: ret\n\
         .section __DATA,__data\n.p2align 3\n_d: .quad _f\n\
         .zerofill __DATA,__bss,_huge,0x40000000,4\n\
         .section __ZZZ,__ptrs\n.p2align 3\n.globl _z\n_z: .quad _huge + 8\n .quad _ext\n\
         .subsections_via_symbols\n",
    );
    for version in ["11", "13"] {
        let dylib = t.link_to_ok(
            &format!("libbss{version}.dylib"),
            &[&o],
            &[
                "-dylib",
                "-platform_version",
                "macos",
                version,
                version,
                "-undefined",
                "dynamic_lookup",
            ],
        );
        let image = std::fs::read(&dylib).unwrap();
        assert!(image.len() < 1 << 20, "{version}: {} bytes", image.len());
        let segs = segments(&image);
        let seg = |name: &str| segs.iter().find(|s| s.name == name).unwrap();
        let (data, zzz, linkedit) = (seg("__DATA"), seg("__ZZZ"), seg("__LINKEDIT"));
        assert!(data.vmsize > 1 << 30 && data.filesize <= 0x4000, "{data:?}");
        assert_eq!(zzz.fileoff, data.fileoff + data.filesize, "{version}");
        assert_eq!(linkedit.fileoff, zzz.fileoff + zzz.filesize, "{version}");
        let ptrs = section(&image, "__ptrs").unwrap();
        assert_eq!(u64::from(ptrs.file_offset), zzz.fileoff, "{version}");
        let huge = sym_addr(&dylib, "_huge");
        let pointer =
            u64::from_le_bytes(image[ptrs.file_offset as usize..][..8].try_into().unwrap());
        // A classic rebase leaves the address, a chained one its image
        // offset in the low 36 bits: the same in a dylib based at 0.
        assert_eq!(
            pointer & 0xf_ffff_ffff,
            huge + 8,
            "{version}: _z does not point 8 bytes into _huge: {pointer:#x}"
        );
        let bind = u64::from_le_bytes(
            image[ptrs.file_offset as usize + 8..][..8]
                .try_into()
                .unwrap(),
        );
        if version == "13" {
            assert_ne!(
                bind >> 63,
                0,
                "the second slot is no chained bind: {bind:#x}"
            );
        }
    }
}
