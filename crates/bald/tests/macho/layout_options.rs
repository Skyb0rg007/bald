//! Mach-O backend tests: layout options.

use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// -dead_strip removes unreachable code without breaking what remains.
///
/// The two halves matter equally. Stripping nothing is the failure this
/// started as (rooting `__compact_unwind` marks every function live, since it
/// holds one record per function pointing at it). Stripping too much is the
/// failure it became: the exception tables are reached ONLY from those unwind
/// records, so dropping them leaves a live function without its LSDA and the
/// first throw reaches std::terminate instead of the handler.
#[test]
fn dead_strip_removes_unreachable_code_and_keeps_exceptions() {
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
    let src = t.path("ds.cpp");
    std::fs::write(
        &src,
        "#include <stdexcept>\n\
         // Big enough that its removal is unambiguous in __text.\n\
         int never_called(int x){ int a=x; for(int i=0;i<64;i++) a=a*31+i; return a; }\n\
         int also_never(int x){ int a=x; for(int i=0;i<64;i++) a=a*17+i; return a; }\n\
         static void thrower(int x){ if (x>0) throw std::runtime_error(\"x\"); }\n\
         int main(){ int c=0;\n\
           try { thrower(1); } catch (const std::exception &) { c++; }\n\
           return c == 1 ? 42 : 1; }\n",
    )
    .unwrap();
    let obj = t.path("ds.o");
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

    let mut text = Vec::new();
    for (label, extra) in [("plain", vec![]), ("strip", vec!["-dead_strip"])] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("ds_{label}.out"), &[&obj], &args);
        assert!(
            out.status.success(),
            "{label}: bald failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must run");
        assert_eq!(
            run.status.code(),
            Some(42),
            "{label}: the program misbehaved (exceptions broken by stripping?)"
        );
        // __text size, read from the section header.
        let d = std::fs::read(&exe).unwrap();
        let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        let mut off = 32usize;
        let mut sz = 0u64;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == 0x19 {
                let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
                for i in 0..n {
                    let p = off + 72 + i * 80;
                    if &d[p..p + 6] == b"__text" {
                        sz = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap());
                    }
                }
            }
            off += csz;
        }
        text.push((label, sz));
        // The dead functions must be gone from the symbol table too.
        if label == "strip" {
            let syms = nm(&exe);
            for dead in ["_never_called", "_also_never"] {
                assert!(
                    !syms.lines().any(|l| l.trim_end().ends_with(dead)),
                    "-dead_strip kept {dead}:\n{syms}"
                );
            }
        }
    }
    assert!(
        text[1].1 < text[0].1,
        "-dead_strip did not shrink __text ({} -> {}); rooting the unwind \
         sections for propagation makes every function reachable",
        text[0].1,
        text[1].1
    );
}

/// Data cut into atoms keeps every `symbol + offset` reference pointing at the
/// same bytes it did before the cut.
///
/// Splitting data is worth 123 KB on a dead-stripped Rust link, but it moves
/// pieces of a section apart from each other, and two things in the
/// relocation renumbering assumed they stayed together. Both are unreachable
/// while only `__text` is split, and both produce a binary that links,
/// runs, and reads the WRONG CONSTANT rather than one that fails to build:
///
///   * `ARM64_RELOC_ADDEND` holds its addend in `r_symbolnum`, which for a
///     section-based relocation is a section index. Renumbering rewrote it.
///   * An `adrp`/`add` pair keeps no target in the relocated field — an
///     absolute does, and the pass read the field for both, so for a pair it
///     was interpreting instruction encoding as an address and picking an
///     arbitrary atom.
///
/// The table below is read at offsets that force exactly that pairing, from
/// two separate `__const` symbols so the section really does get cut.
#[test]
fn data_atoms_keep_offset_references_pointing_at_the_right_bytes() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let src = t.path("da.c");
    // The shape that matters: an ADDEND small enough to be mistaken for a
    // section index. `take(blob+2)` forces the address to be materialised as
    // `symbol + 2` through an adrp/add pair, and the pair keeps its addend in
    // ARM64_RELOC_ADDEND's `r_symbolnum` — the field a section-based
    // relocation uses for its section number. Renumbering rewrote it, so the
    // addend became a piece index and the program read the wrong byte. Large
    // addends survive only because the guard rejects them as out of range.
    // Two functions and two `__const` symbols so both sections really split.
    std::fs::write(
        &src,
        "static const volatile char blob[32] =\n\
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
           return 42; }\n",
    )
    .unwrap();
    for arch in ["arm64-apple-macos11", "x86_64-apple-macos11"] {
        let obj = t.path(&format!("da_{arch}.o"));
        let cc = Command::new("clang")
            .args(["-target", arch, "-isysroot", &sdk, "-O2", "-c"])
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
        // -dead_strip is what turns atom splitting on.
        let (exe, out) = t.link_to(
            &format!("da_{arch}.out"),
            &[&obj],
            &["-dead_strip", "-lSystem", "-L", &format!("{sdk}/usr/lib")],
        );
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if !arch.starts_with("arm64") {
            continue; // linked, but this host cannot run it
        }
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must run");
        assert_eq!(
            run.status.code(),
            Some(42),
            "{arch}: a constant read through `symbol + offset` came back wrong \
             after __const was cut into atoms"
        );
    }
}

/// A symbol nothing defines is a link error in a dylib or bundle, unless
/// `-undefined dynamic_lookup` asks for it to be resolved at load time.
///
/// bald used to hand every dylib and bundle a flat runtime lookup for any
/// name it could not place, so NO dylib link ever reported an undefined
/// symbol — a missing library or a misspelled name produced a file that
/// linked cleanly and then failed at dlopen, where ld64 fails at build time.
/// In the two-level namespace bald emits, every import records the dylib it
/// came from, so a name no dylib exports genuinely cannot be bound.
///
/// The opt-in is not academic: it is how a Python C extension is linked,
/// since the symbols it calls live in the interpreter that will load it.
#[test]
fn undefined_symbols_in_a_bundle_are_an_error_unless_dynamic_lookup() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let plug = t.cc(
        "plug.c",
        "extern int host_provides(int);\n\
         int plugin_entry(void){ return host_provides(20) + 2; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // Without the flag: refused, naming the symbol.
    let args: Vec<&str> = ["-bundle"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (_, out) = t.link_to("strict.bundle", &[&plug], &args);
    assert!(
        !out.status.success(),
        "an undefined symbol in a bundle linked silently; it will fail at dlopen instead"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("host_provides"),
        "the error must name the symbol, got: {err}"
    );

    // With it: linked, and the loader really does supply the symbol.
    let args: Vec<&str> = ["-bundle", "-undefined", "dynamic_lookup"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (bundle, out) = t.link_to("dyn.bundle", &[&plug], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A host that defines the symbol, loads the bundle, and calls into it.
    let host_src = t.path("host.c");
    std::fs::write(
        &host_src,
        "#include <dlfcn.h>\n\
         int host_provides(int x){ return x*2; }\n\
         int main(int argc, char **argv){\n\
           void *h = dlopen(argv[1], RTLD_NOW); if(!h) return 1;\n\
           int (*f)(void) = (int(*)(void))dlsym(h, \"plugin_entry\");\n\
           if(!f) return 2;\n\
           return f(); }\n",
    )
    .unwrap();
    let host = t.path("host");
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
    let run = Command::new(&host).arg(&bundle).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(42),
        "the dynamic-lookup symbol did not bind to the loader's definition"
    );
}

/// `-compatibility_version` and `-current_version` reach LC_ID_DYLIB.
///
/// CMake passes both for every versioned shared library it builds, so
/// rejecting them fails the link of any such project outright — which is what
/// bald did ("unknown flag"). The values are compared against ld64.lld's,
/// since the packed encoding (16 bits of major, 8 each of minor and patch) is
/// easy to get subtly wrong.
#[test]
fn dylib_versions_are_recorded_and_validated() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("v.c", "int lib_fn(void){ return 7; }\n");
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let args: Vec<&str> = [
        "-dylib",
        "-install_name",
        "/tmp/libv.dylib",
        "-compatibility_version",
        "2.3",
        "-current_version",
        "4.5.6",
    ]
    .iter()
    .copied()
    .chain(libs.iter().copied())
    .collect();
    let (exe, out) = t.link_to("libv.dylib", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Read the two version words straight out of LC_ID_DYLIB.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut found = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0xd {
            // LC_ID_DYLIB: cmd, cmdsize, name_off, timestamp, current, compat
            let cur = u32::from_le_bytes(d[off + 16..off + 20].try_into().unwrap());
            let compat = u32::from_le_bytes(d[off + 20..off + 24].try_into().unwrap());
            found = Some((cur, compat));
        }
        off += csz;
    }
    // 4.5.6 -> 0x00040506, 2.3.0 -> 0x00020300
    assert_eq!(
        found,
        Some((0x0004_0506, 0x0002_0300)),
        "LC_ID_DYLIB versions"
    );

    // A field that cannot hold the value must be refused, not wrapped into
    // the neighbouring one.
    for bad in ["1.0.256", "70000.0", "nope", "1.2.3.4"] {
        let args: Vec<&str> = [
            "-dylib",
            "-install_name",
            "/tmp/x.dylib",
            "-current_version",
            bad,
        ]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
        let (_, out) = t.link_to(&format!("bad{bad}.dylib"), &[&o], &args);
        assert!(!out.status.success(), "-current_version {bad} was accepted");
    }
}

/// Mach-O flags beginning with `-m` are not linker emulations.
///
/// The ELF `-m<emulation>` prefix rule matched them first, so
/// `-multiply_defined suppress` failed the link with "unsupported emulation
/// ultiply_defined" — the flag's own name with its first letter eaten. `-map`
/// had already been fixed this way; these are the rest of the family. Options
/// Bald deliberately does not implement must still reach their named error,
/// rather than the generic ELF-emulation path.
#[test]
fn macho_flags_starting_with_m_are_not_read_as_emulations() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("m.c", "int main(void){ return 42; }\n");
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let map = t.path("m.map");
    let map = map.to_str().unwrap();
    for extra in [vec!["-multiply_defined", "suppress"], vec!["-map", map]] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("m{}.out", extra[0].len()), &[&o], &args);
        assert!(
            out.status.success(),
            "{extra:?} rejected: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe).output().unwrap();
        assert_eq!(run.status.code(), Some(42), "{extra:?} changed the output");
    }

    let (_, out) = t.link_to(
        "max-common-align.out",
        &[&o],
        &["-max_default_common_align", "8"],
    );
    assert!(
        !out.status.success(),
        "an unimplemented alignment cap was ignored"
    );
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        error.contains("-max_default_common_align is not implemented")
            && !error.contains("unsupported emulation"),
        "the Mach-O option was misclassified:\n{error}"
    );
}

/// `-dependency_info` writes the file Xcode reads back to decide what to
/// rebuild. Erroring on the flag fails every Xcode-driven link.
///
/// The format is a flat sequence of (opcode byte, NUL-terminated path)
/// records, read off ld64's own output: 0x00 the linker version, 0x10 an
/// input, 0x40 the output.
#[test]
fn dependency_info_records_the_inputs_and_the_output() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("dep.c", "int main(void){ return 42; }\n");
    let dep = t.path("dep.info");
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let dep_s = dep.display().to_string();
    let args: Vec<&str> = ["-dependency_info", &dep_s]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("dep.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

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

/// `-exported_symbols_list` makes the unlisted symbols LOCAL, not merely
/// absent from the export trie.
///
/// bald filtered only the trie, which is what dyld binds against — so the
/// flag looked implemented while `nm -g`, and anything else reading the
/// symbol table, still saw every global. Measured against ld64.lld on the
/// same inputs: 4 external symbols where ld64 emitted 2.
///
/// `__mh_execute_header` is part of it. It is synthesized rather than read
/// from an input, so the demotion has to reach it separately, and it has to
/// be emitted in the locals region because LC_DYSYMTAB describes the table as
/// locals-then-externals.
#[test]
fn exported_symbols_list_demotes_everything_else_to_local() {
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
        "ex.c",
        "int keep_me(void){ return 1; }\n\
         int hide_me(void){ return 2; }\n\
         int main(void){ return keep_me() + hide_me() + 39; }\n",
    );
    let list = t.path("exports.txt");
    std::fs::write(&list, "_main\n_keep_me\n").unwrap();
    let list_s = list.display().to_string();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let args: Vec<&str> = ["-exported_symbols_list", &list_s]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("ex.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "the program stopped working");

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

/// `-sectcreate <seg> <sect> <file>` puts a file's bytes in the output.
///
/// This is how a macOS command line tool carries its Info.plist
/// (`__TEXT,__info_plist`), which codesigning and entitlements read back out
/// of the binary — so rejecting the flag, which bald did, fails that build
/// outright. The bytes are checked by locating the section header and reading
/// the image at its offset, since the point of the flag is that the contents
/// arrive intact.
///
/// A segment bald does not emit is refused rather than written: the section
/// would land in __DATA while still naming its own segment, which otool
/// reports as "does not match segment".
#[test]
fn sectcreate_embeds_a_file_as_a_section() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("sc.c", "int main(void){ return 42; }\n");
    let plist = t.path("Info.plist");
    let body = "<?xml version=\"1.0\"?><plist><dict><key>CFBundleIdentifier</key>\
                <string>com.example.tool</string></dict></plist>";
    std::fs::write(&plist, body).unwrap();
    let plist_s = plist.display().to_string();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let args: Vec<&str> = ["-sectcreate", "__TEXT", "__info_plist", &plist_s]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("sc.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(run.status.code(), Some(42), "the program stopped working");

    // Find __TEXT,__info_plist in the section headers and read the bytes it
    // points at.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut found: Option<(usize, usize, String)> = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x19 {
            let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
            let seg = String::from_utf8_lossy(&d[off + 8..off + 24])
                .trim_end_matches('\0')
                .to_string();
            for i in 0..n {
                let p = off + 72 + i * 80;
                let sect = String::from_utf8_lossy(&d[p..p + 16])
                    .trim_end_matches('\0')
                    .to_string();
                if sect == "__info_plist" {
                    let size = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap()) as usize;
                    let foff = u32::from_le_bytes(d[p + 48..p + 52].try_into().unwrap()) as usize;
                    // The section's own segname must agree with the segment
                    // command holding it.
                    let own_seg = String::from_utf8_lossy(&d[p + 16..p + 32])
                        .trim_end_matches('\0')
                        .to_string();
                    assert_eq!(own_seg, seg, "section names a segment it is not in");
                    found = Some((foff, size, own_seg));
                }
            }
        }
        off += csz;
    }
    let (foff, size, seg) = found.expect("__info_plist is not in the output");
    assert_eq!(seg, "__TEXT");
    assert_eq!(size, body.len(), "section size");
    assert_eq!(
        &d[foff..foff + size],
        body.as_bytes(),
        "the contents did not survive"
    );

    // A segment bald does not otherwise emit. This used to be refused,
    // because the writer emitted a fixed set and the section would have been
    // laid out inside __DATA while still naming __CUSTOM — "does not match
    // segment". Segments are a list now, so it gets one of its own, and
    // `-segprot` can say what it may be used for.
    let args: Vec<&str> = [
        "-sectcreate",
        "__CUSTOM",
        "__blob",
        &plist_s,
        "-segprot",
        "__CUSTOM",
        "r",
        "r",
    ]
    .iter()
    .copied()
    .chain(libs.iter().copied())
    .collect();
    let (custom, out) = t.link_to("sc_custom.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&custom)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "a custom segment broke the program"
    );

    let d = std::fs::read(&custom).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut seen: Option<(i32, i32, Vec<String>)> = None;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x19 {
            let name = String::from_utf8_lossy(&d[off + 8..off + 24])
                .trim_end_matches('\0')
                .to_string();
            if name == "__CUSTOM" {
                let maxprot = i32::from_le_bytes(d[off + 56..off + 60].try_into().unwrap());
                let initprot = i32::from_le_bytes(d[off + 60..off + 64].try_into().unwrap());
                let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
                let secs = (0..n)
                    .map(|i| {
                        let p = off + 72 + i * 80;
                        // The section's own segname must agree with the
                        // segment holding it.
                        assert_eq!(
                            String::from_utf8_lossy(&d[p + 16..p + 32]).trim_end_matches('\0'),
                            "__CUSTOM",
                            "the section names a segment it is not in"
                        );
                        String::from_utf8_lossy(&d[p..p + 16])
                            .trim_end_matches('\0')
                            .to_string()
                    })
                    .collect();
                seen = Some((maxprot, initprot, secs));
            }
        }
        off += csz;
    }
    let (maxprot, initprot, secs) = seen.expect("no __CUSTOM segment was emitted");
    assert_eq!(
        secs,
        vec!["__blob".to_string()],
        "__CUSTOM holds the wrong sections"
    );
    // -segprot asked for read-only; the default for a data segment is rw.
    assert_eq!(
        (maxprot, initprot),
        (1, 1),
        "-segprot did not set the protections"
    );

    // A protection that is not r/w/x is a mistake, not something to ignore.
    let args: Vec<&str> = ["-segprot", "__DATA", "rq", "r"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (_, out) = t.link_to("sc_badprot.out", &[&o], &args);
    assert!(!out.status.success(), "-segprot rq was accepted");

    // A missing file fails before anything is written.
    let args: Vec<&str> = ["-sectcreate", "__TEXT", "__x", "/nonexistent/nope"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (_, out) = t.link_to("sc_missing.out", &[&o], &args);
    assert!(
        !out.status.success(),
        "a missing -sectcreate file was accepted"
    );
}

/// `-sectalign` raises a section's alignment.
///
/// Honoured rather than consumed, unlike most of the flags bald accepts and
/// discards: ignoring an alignment request UNDER-aligns, and that is the one
/// direction that can break a program rather than merely waste space. The
/// resulting address is compared against ld64.lld's for the same request.
#[test]
fn sectalign_raises_a_sections_alignment() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("sa.c", "int main(void){ return 42; }\n");
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // The address of __TEXT,__text, read from its section header.
    let text_addr = |exe: &Path| -> u64 {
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
                    if &d[p..p + 6] == b"__text" {
                        return u64::from_le_bytes(d[p + 32..p + 40].try_into().unwrap());
                    }
                }
            }
            off += csz;
        }
        0
    };

    let (plain, out) = t.link_to("sa_plain.out", &[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let before = text_addr(&plain);

    // Both spellings ld64 accepts for the same value.
    for spelling in ["0x4000", "16384"] {
        let args: Vec<&str> = ["-sectalign", "__TEXT", "__text", spelling]
            .iter()
            .copied()
            .chain(libs.iter().copied())
            .collect();
        let (exe, out) = t.link_to(&format!("sa_{spelling}.out"), &[&o], &args);
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe).output().unwrap();
        assert_eq!(
            run.status.code(),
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

    // An alignment that is not a power of two is a mistake, not a rounding
    // opportunity.
    let args: Vec<&str> = ["-sectalign", "__TEXT", "__text", "3"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (_, out) = t.link_to("sa_bad.out", &[&o], &args);
    assert!(!out.status.success(), "-sectalign 3 was accepted");
}

/// -dead_strip keeps a personality routine that only `__eh_frame` names.
///
/// FDE back-references to functions are deliberately NOT followed when
/// marking atoms live — there is one per function, so following them keeps
/// everything and strips nothing. But a CIE also names a personality routine,
/// and that IS a real dependency: ordinary code nothing else refers to.
///
/// Dropping it leaves `_Unwind_RaiseException` calling address zero, which
/// showed up as a SIGILL at the image base on the first panic of a
/// dead-stripped Rust program. It only became reachable once `__text` began
/// splitting into atoms — before that the routine survived by accident,
/// inside whatever large atom happened to stay live.
///
/// Written in assembly because the shape is what matters: the personality has
/// to be DEFINED in the link. In C++ it is `___gxx_personality_v0`, imported
/// from libc++abi, which can never be stripped and so cannot fail this way.
#[test]
fn dead_strip_keeps_a_personality_routine_named_only_by_eh_frame() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // .cfi_personality is what puts the routine in the CIE and nowhere else.
    // The LSDA and the frame setup keep the unwind info in DWARF form rather
    // than letting it collapse into a compact-unwind encoding with no
    // __eh_frame at all.
    let o = t.cc_for(
        "arm64-apple-macos11",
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
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let args: Vec<&str> = ["-dead_strip"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("pers.out", &[&o], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42), "the program misbehaved");
    let syms = nm(&exe);
    assert!(
        syms.lines()
            .any(|l| l.trim_end().ends_with("_my_personality")),
        "-dead_strip dropped the personality routine; unwinding will call \
         address zero:\n{syms}"
    );
}

/// A small ARM64_RELOC_ADDEND must not make its section unsplittable.
///
/// `keep_whole` decides whether a section may be cut into atoms at all. It
/// walked the relocations looking for section-based ones it could not resolve
/// — and ARM64_RELOC_ADDEND looks exactly like one: it is not extern, and its
/// `r_symbolnum` is the ADDEND, not a section index. Reading it as an index
/// marked `keep_whole[addend - 1]`.
///
/// An addend of 1 therefore pinned section 0. On a Rust link section 0 of
/// libstd is its `__text` — 322 KB and 1350 symbols kept together as one
/// atom, so reaching `main` kept every function in the standard library. It
/// was worth 261 KB, and nothing failed: the binary ran correctly, just huge.
///
/// Reproducing it needs three things, and missing any one hides the bug:
///
///   * an addend SMALL enough to look like a section index. `take(blob + 1)`
///     forces exactly 1; the offsets a normal array access produces (8, 16,
///     24) are past the section count and are skipped by the range check.
///   * the dead function must not sit at offset 0 of `__text`, where it would
///     share an atom with `ltmp0`, the section-start anchor — anything
///     referring to the section base then keeps it alive whatever splitting
///     does. Hence `never_called` last.
///   * `volatile`, so the read is not folded away at compile time.
#[test]
fn a_small_addend_does_not_pin_its_whole_section() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let src = t.path("pin.c");
    std::fs::write(
        &src,
        "static const volatile char blob[8] = {0,11,22,33,44,55,66,77};\n\
         __attribute__((noinline)) static int take(const volatile char *p){ return *p; }\n\
         int main(void){ return take(blob+1) + 31; }\n\
         int never_called(int x){ int a=x; for(int i=0;i<64;i++) a=a*31+i; return a; }\n",
    )
    .unwrap();
    let obj = t.path("pin.o");
    let cc = Command::new("clang")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-isysroot",
            &sdk,
            "-O2",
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

    // The premise: the object really does carry an addend of 1. Without it
    // this test would pass for the wrong reason.
    let raw = std::fs::read(&obj).unwrap();
    let has_addend_1 = {
        // Walk LC_SEGMENT_64's sections for their relocation tables and look
        // for type 10 (ARM64_RELOC_ADDEND) with r_symbolnum == 1.
        let ncmds = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
        let mut off = 32usize;
        let mut found = false;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
            let csz = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == 0x19 {
                let n = u32::from_le_bytes(raw[off + 64..off + 68].try_into().unwrap()) as usize;
                for i in 0..n {
                    let p = off + 72 + i * 80;
                    let reloff =
                        u32::from_le_bytes(raw[p + 56..p + 60].try_into().unwrap()) as usize;
                    let nreloc =
                        u32::from_le_bytes(raw[p + 60..p + 64].try_into().unwrap()) as usize;
                    for k in 0..nreloc {
                        let e = reloff + k * 8;
                        let info = u32::from_le_bytes(raw[e + 4..e + 8].try_into().unwrap());
                        let r_type = (info >> 28) & 0xf;
                        let r_extern = (info >> 27) & 1;
                        let symnum = info & 0x00ff_ffff;
                        if r_type == 10 && r_extern == 0 && symnum == 1 {
                            found = true;
                        }
                    }
                }
            }
            off += csz;
        }
        found
    };
    assert!(
        has_addend_1,
        "the test object carries no ARM64_RELOC_ADDEND of 1; it proves nothing"
    );

    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let args: Vec<&str> = ["-dead_strip"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("pin.out", &[&obj], &args);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42), "the program misbehaved");

    let syms = nm(&exe);
    assert!(
        !syms
            .lines()
            .any(|l| l.trim_end().ends_with("_never_called")),
        "-dead_strip kept _never_called: an addend of 1 was read as a section \
         index and pinned __text as a single atom\n{syms}"
    );
}

/// `-headerpad_max_install_names` reserves room install_name_tool can use.
///
/// install_name_tool rewrites an install name IN PLACE, so making one longer
/// needs slack reserved at link time. bald reserved none — measured against
/// ld64.lld, 0 bytes where it left 1024 — so the rewrite failed outright on
/// any bald-linked dylib. That rewrite is what Homebrew's relocation step and
/// most macOS packaging do, and the error even names the flag that was
/// missing.
///
/// The control half matters as much as the test: it links the same dylib
/// WITHOUT the flag and requires the rewrite to fail. Otherwise a change that
/// made the original name long enough to hold the replacement would leave
/// this passing while reserving nothing.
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
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("hp.c", "int f(void){ return 42; }\n");
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    // Much longer than the name it replaces, which is the whole point.
    const LONG: &str =
        "/a/very/long/replacement/path/that/is/much/longer/than/the/original/libx.dylib";

    let link = |name: &str, pad: bool| -> PathBuf {
        let mut args: Vec<&str> = vec!["-dylib", "-install_name", "/tmp/libx.dylib"];
        if pad {
            args.push("-headerpad_max_install_names");
        }
        let args: Vec<&str> = args.into_iter().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(name, &[&o], &args);
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    };

    // Control: without the flag the rewrite must be refused. If this ever
    // succeeds the test below proves nothing.
    let plain = link("hp_plain.dylib", false);
    let r = Command::new("install_name_tool")
        .args(["-id", LONG])
        .arg(&plain)
        .output()
        .unwrap();
    assert!(
        !r.status.success(),
        "install_name_tool grew an install name with no reserved padding; \
         this test can no longer tell whether the padding is there"
    );

    // With the flag: the rewrite succeeds and takes effect.
    let padded = link("hp_padded.dylib", true);
    let r = Command::new("install_name_tool")
        .args(["-id", LONG])
        .arg(&padded)
        .output()
        .unwrap();
    assert!(
        r.status.success(),
        "install_name_tool could not rewrite the install name: {}",
        String::from_utf8_lossy(&r.stderr)
    );
    let id = Command::new("otool")
        .arg("-D")
        .arg(&padded)
        .output()
        .unwrap();
    let id = String::from_utf8_lossy(&id.stdout);
    assert!(id.contains(LONG), "the install name did not change:\n{id}");
}

/// `-headerpad <size>` reads its size as HEXADECIMAL, as ld64 does.
///
/// `-headerpad 20` reserves 32 bytes, not 20. Reading it as decimal would
/// under-reserve silently, which shows up only when a later
/// install_name_tool run fails.
#[test]
fn headerpad_size_is_hexadecimal() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("hx.c", "int main(void){ return 42; }\n");
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // Bytes between the end of the load commands and the first section.
    let pad_of = |exe: &Path| -> u64 {
        let d = std::fs::read(exe).unwrap();
        let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
        let sizeofcmds = u32::from_le_bytes(d[20..24].try_into().unwrap()) as u64;
        let mut off = 32usize;
        let mut first = u64::MAX;
        for _ in 0..ncmds {
            let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
            let csz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmd == 0x19 {
                let n = u32::from_le_bytes(d[off + 64..off + 68].try_into().unwrap()) as usize;
                for i in 0..n {
                    let p = off + 72 + i * 80;
                    let fo = u32::from_le_bytes(d[p + 48..p + 52].try_into().unwrap()) as u64;
                    if fo != 0 {
                        first = first.min(fo);
                    }
                }
            }
            off += csz;
        }
        first - 32 - sizeofcmds
    };

    for (spelling, want) in [("0x100", 256u64), ("100", 256), ("20", 32)] {
        let args: Vec<&str> = ["-headerpad", spelling]
            .iter()
            .copied()
            .chain(libs.iter().copied())
            .collect();
        let (exe, out) = t.link_to(&format!("hx_{spelling}.out"), &[&o], &args);
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(pad_of(&exe), want, "-headerpad {spelling}");
        let run = Command::new(&exe).output().unwrap();
        assert_eq!(
            run.status.code(),
            Some(42),
            "-headerpad {spelling} broke the program"
        );
    }

    // With no -headerpad at all, ld64 still reserves 32 bytes. Reserving
    // none meant install_name_tool failed on any binary that had not asked
    // for room explicitly, where ld64 leaves a little.
    let (deflt, out) = t.link_to("hx_default.out", &[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        pad_of(&deflt),
        32,
        "the default headerpad does not match ld64's"
    );

    // Not a hexadecimal number at all.
    let args: Vec<&str> = ["-headerpad", "zz"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (_, out) = t.link_to("hx_bad.out", &[&o], &args);
    assert!(!out.status.success(), "-headerpad zz was accepted");
}

fn dead_strip_run(t: &Md, objects: &[&Path]) -> (PathBuf, Option<i32>) {
    let sdk = sdk_path().expect("SDK");
    let lib_dir = format!("{sdk}/usr/lib");
    let (exe, out) = t.link(objects, &["-dead_strip", "-lSystem", "-L", &lib_dir]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let code = Command::new(&exe).status().unwrap().code();
    (exe, code)
}

/// Dead stripping keeps only the copy of a weak function that resolution
/// chose. Every reference resolves to that copy, but liveness used to mark
/// all copies, and a same-object reference kept that object's own copy:
/// libLLVM carried 11 MB of duplicate inline functions ld64 drops.
#[test]
fn dead_strip_keeps_only_the_chosen_weak_copy() {
    if !can_execute_macho() || sdk_path().is_none() {
        eprintln!("skipping: not a macOS arm64 host with an SDK");
        return;
    }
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
    let (exe, code) = dead_strip_run(&t, &[&main, &first, &second]);
    assert_eq!(code, Some(0x12));
    let text = objdump_d(&exe);
    assert!(
        !text.contains("#0x5678"),
        "the unchosen weak copy survived dead stripping:\n{text}"
    );
}

/// ARM64_RELOC_ADDEND carries the next relocation's addend where a
/// section-based relocation keeps its section number. Liveness read an
/// addend of 3 as a reference to the third atom and kept it.
#[test]
fn dead_strip_does_not_read_addends_as_sections() {
    if !can_execute_macho() || sdk_path().is_none() {
        eprintln!("skipping: not a macOS arm64 host with an SDK");
        return;
    }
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
    let (exe, code) = dead_strip_run(&t, &[&main, &asm]);
    assert_eq!(code, Some(29));
    let text = objdump_d(&exe);
    for marker in ["#0x6666", "#0x7777"] {
        assert!(!text.contains(marker), "{marker} survived:\n{text}");
    }
}

/// A common (tentative) definition nothing live names is stripped, as
/// ld64 strips it; one that is named stays.
#[test]
fn dead_strip_drops_unreferenced_commons() {
    if !can_execute_macho() || sdk_path().is_none() {
        eprintln!("skipping: not a macOS arm64 host with an SDK");
        return;
    }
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
    let (exe, code) = dead_strip_run(&t, &[&main, &commons]);
    assert_eq!(code, Some(6));
    let symbols = nm(&exe);
    assert!(symbols.contains("_used_common"), "{symbols}");
    assert!(!symbols.contains("_unused_common"), "{symbols}");
}

/// At `-O1` and above ld64 folds identical functions no other image can
/// see: local and hidden functions, and auto-hidden weak definitions (the
/// `linkonce_odr unnamed_addr` inline and template code of C++). An
/// exported function keeps its own address, and `-no_deduplicate` (which
/// clang passes at -O0) folds nothing.
#[test]
fn optimized_links_deduplicate_unobservable_functions() {
    if !can_execute_macho() || sdk_path().is_none() {
        eprintln!("skipping: not a macOS arm64 host with an SDK");
        return;
    }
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
    let sdk = sdk_path().unwrap();
    let lib_dir = format!("{sdk}/usr/lib");
    let address = |exe: &Path, name: &str| sym_addr(exe, name);
    for (flags, folded) in [
        (vec!["-O2"], true),
        (vec!["-O2", "-no_deduplicate"], false),
        (vec![], false),
    ] {
        let mut args = flags.clone();
        args.extend(["-lSystem", "-L", &lib_dir]);
        let (exe, out) = t.link(&[&main, &functions], &args);
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(Command::new(&exe).status().unwrap().code(), Some(0));
        assert_ne!(address(&exe, "_h1"), address(&exe, "_h2"), "{flags:?}");
        assert_eq!(
            address(&exe, "_h3") == address(&exe, "_h4"),
            folded,
            "{flags:?}"
        );
        assert_eq!(
            address(&exe, "_p1") == address(&exe, "_p2"),
            folded,
            "{flags:?}"
        );
    }
}

fn weak_function(name: &str, hidden: bool, value: u32) -> String {
    let directive = if hidden {
        ".weak_def_can_be_hidden"
    } else {
        ".weak_definition"
    };
    format!(
        "    .globl {name}\n    {directive} {name}\n    .p2align 2\n{name}:\n\
         \x20   mov w0, #{value:#x}\n    ret\n"
    )
}

fn weak_functions(functions: &[(&str, bool, u32)]) -> String {
    let mut source = String::from("    .section __TEXT,__text,regular,pure_instructions\n");
    for &(name, hidden, value) in functions {
        source.push_str(&weak_function(name, hidden, value));
    }
    source + "    .subsections_via_symbols\n"
}

/// Without dead stripping, ld64 still discards the copies of a weak
/// function resolution did not choose. bald placed every copy, which left
/// clang 5% bigger than Apple ld's build.
#[test]
fn unchosen_weak_copies_are_discarded_without_dead_stripping() {
    if !can_execute_macho() || sdk_path().is_none() {
        eprintln!("skipping: not a macOS arm64 host with an SDK");
        return;
    }
    let t = Md::new();
    let first = t.cc("first.S", &weak_functions(&[("_w", false, 0x12)]));
    let second = t.cc("second.S", &weak_functions(&[("_w", false, 0x5678)]));
    let main = t.cc("main.c", "int w(void); int main(void){ return w(); }");
    let sdk = sdk_path().unwrap();
    let lib_dir = format!("{sdk}/usr/lib");
    let (exe, out) = t.link(&[&main, &first, &second], &["-lSystem", "-L", &lib_dir]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(0x12));
    let text = objdump_d(&exe);
    assert!(
        !text.contains("#0x5678"),
        "the unchosen copy was placed:\n{text}"
    );
}

/// A folded function is placed where its class's representative is. When
/// that representative is a discarded weak copy, a live member must take
/// its place; otherwise every call to the class branched to address zero.
#[test]
fn folds_survive_their_representative_being_discarded() {
    if !can_execute_macho() || sdk_path().is_none() {
        eprintln!("skipping: not a macOS arm64 host with an SDK");
        return;
    }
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
    let sdk = sdk_path().unwrap();
    let lib_dir = format!("{sdk}/usr/lib");
    let (exe, out) = t.link(
        &[&main, &first, &second],
        &["-O2", "-lSystem", "-L", &lib_dir],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(12));
}
