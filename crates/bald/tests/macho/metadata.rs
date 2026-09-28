//! Mach-O backend tests: metadata.

use bald_test_support_macho::image::*;
use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// `-fixup_chains` produces a runnable executable whose fixups Apple's own
/// tooling can read.
///
/// Chained fixups replace the LC_DYLD_INFO opcode streams: the information
/// lives in the data, so `llvm-objdump --bind` shows nothing by design and the
/// classic-metadata tests above deliberately exercise the other encoder. What
/// matters here is that dyld accepts it, which only running it can show.
///
/// It is OPT-IN, not the default. dyld will not load a chained-fixups DYLIB
/// without `LC_UUID` ("missing LC_UUID load command"), and bald does not emit
/// one yet; raising the deployment target to 12.0 to get the dyld4 path makes
/// that requirement apply to classic dylibs too. Executables are complete.
#[test]
fn chained_fixups_executable_runs_and_is_readable() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "cf.c",
        "extern int snprintf(char*, unsigned long, const char*, ...);\n\
         int main(void){ char b[8]; snprintf(b, sizeof b, \"%d\", 20); return b[0]=='2' ? 9 : 1; }",
    );
    let (exe, out) = t.link(
        &[&o],
        &["-fixup_chains", "-lSystem", "-L", &format!("{sdk}/usr/lib")],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&exe).status().unwrap().code(),
        Some(9),
        "a chained-fixups executable must run"
    );

    // The command set swaps one LC_DYLD_INFO_ONLY for two linkedit_data
    // commands. Getting the COUNT wrong does not truncate the file, it makes
    // every later command invisible — including LC_CODE_SIGNATURE, which arm64
    // requires and whose absence is a silent kill. Assert both are visible.
    let hdrs = Command::new("otool")
        .args(["-l"])
        .arg(&exe)
        .output()
        .unwrap();
    let h = String::from_utf8_lossy(&hdrs.stdout);
    for cmd in [
        "LC_DYLD_CHAINED_FIXUPS",
        "LC_DYLD_EXPORTS_TRIE",
        "LC_CODE_SIGNATURE",
    ] {
        assert!(h.contains(cmd), "{cmd} missing (ncmds too low?):\n{h}");
    }
    assert!(
        !h.contains("LC_DYLD_INFO"),
        "classic metadata must be gone:\n{h}"
    );

    // And Apple's own reader agrees about what the chain says.
    let di = Command::new("dyld_info")
        .args(["-fixups"])
        .arg(&exe)
        .output();
    if let Ok(di) = di {
        let s = String::from_utf8_lossy(&di.stdout);
        if di.status.success() && s.contains("bind") {
            assert!(
                s.contains("_snprintf"),
                "dyld_info should name the bind:\n{s}"
            );
        }
    }
}

/// Every image carries an LC_UUID, and it is a deterministic digest of itself.
///
/// dyld identifies images by this and a crash report on a binary without one
/// says "<no uuid>" and cannot symbolicate — bald's own crash reports did,
/// throughout the rounds that used them to find bugs. It also matters for the
/// dyld4 path, which refuses a dylib that has none.
///
/// The UUID is a hash of the image with its own field zeroed, so: same inputs
/// give the same UUID (reproducible builds), and any change to the output
/// changes it.
#[test]
fn images_carry_a_deterministic_uuid() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let uuid_of = |p: &Path| -> String {
        let o = Command::new("otool").args(["-l"]).arg(p).output().unwrap();
        let t = String::from_utf8_lossy(&o.stdout).to_string();
        let mut lines = t.lines().skip_while(|l| !l.contains("cmd LC_UUID"));
        lines
            .find(|l| l.trim_start().starts_with("uuid "))
            .map(|l| l.split_whitespace().nth(1).unwrap_or("").to_string())
            .unwrap_or_default()
    };
    let t = Md::new();
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let a = t.cc("ua.c", "int main(void){ return 3; }");
    let b = t.cc("ub.c", "int main(void){ return 4; }");

    // Same name in different directories: the ad-hoc signature takes its
    // CodeDirectory identifier from the output FILE NAME, so comparing
    // differently-named outputs would differ for that reason alone.
    let (d1, d2) = (t.path("u1"), t.path("u2"));
    std::fs::create_dir_all(&d1).unwrap();
    std::fs::create_dir_all(&d2).unwrap();
    let link = |dir: &Path, obj: &Path| -> PathBuf {
        let out = Command::new(env!("CARGO_BIN_EXE_bald"))
            .arg("-o")
            .arg(dir.join("out"))
            .arg(obj)
            .args(libs)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        dir.join("out")
    };
    let p1 = link(&d1, &a);
    let u1 = uuid_of(&p1);
    assert!(!u1.is_empty(), "no LC_UUID in the image");
    assert_ne!(
        u1, "00000000-0000-0000-0000-000000000000",
        "UUID left zeroed"
    );
    // RFC 4122 version 4 / variant 1, as ld64 stamps.
    assert_eq!(u1.as_bytes()[14], b'4', "version nibble: {u1}");
    assert!(
        matches!(u1.as_bytes()[19], b'8' | b'9' | b'a' | b'A' | b'b' | b'B'),
        "variant: {u1}"
    );

    let p2 = link(&d2, &a);
    assert_eq!(u1, uuid_of(&p2), "same inputs must give the same UUID");

    let p3 = link(&d2, &b);
    assert_ne!(
        u1,
        uuid_of(&p3),
        "different content must give a different UUID"
    );

    // And the image still loads and is signed correctly with the field filled.
    assert_eq!(Command::new(&p1).status().unwrap().code(), Some(3));
    assert!(
        Command::new("codesign")
            .args(["-vvv"])
            .arg(&p1)
            .status()
            .unwrap()
            .success(),
        "signature must cover the patched UUID"
    );
}

/// LC_FUNCTION_STARTS lists where the functions are.
///
/// It exists to symbolicate a STRIPPED image, where the symbol table is gone,
/// so it must include statics — symbols bald does not put in the output symbol
/// table at all. Every crash report used to chase the Mach-O bugs in earlier
/// rounds was working without this.
#[test]
fn function_starts_cover_statics_too() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "fs.c",
        r#"
__attribute__((noinline)) static int hidden_one(int x){ return x + 1; }
__attribute__((noinline)) static int hidden_two(int x){ return x + 2; }
__attribute__((noinline)) int exported_one(int x){ return hidden_one(x) + hidden_two(x); }
int main(void){ return exported_one(3); }
"#,
    );
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(9));

    let di = Command::new("dyld_info")
        .args(["-function_starts"])
        .arg(&exe)
        .output();
    let Ok(di) = di else {
        eprintln!("skipping: no dyld_info");
        return;
    };
    if !di.status.success() {
        eprintln!("skipping: dyld_info failed");
        return;
    }
    let text = String::from_utf8_lossy(&di.stdout);
    let n = text
        .lines()
        .filter(|l| l.trim_start().starts_with("0x"))
        .count();
    // main, exported_one and both statics — four functions, though only two
    // have names in the symbol table.
    assert!(
        n >= 4,
        "expected at least 4 function starts, got {n}:\n{text}"
    );
    assert!(text.contains("_main"), "main missing:\n{text}");

    // The addresses must be inside __TEXT and strictly increasing (they are
    // encoded as deltas, so a zero or negative delta would truncate the list).
    let addrs: Vec<u64> = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
        .collect();
    assert!(
        addrs.windows(2).all(|w| w[0] < w[1]),
        "not strictly increasing: {addrs:?}"
    );
}

/// Relinking with nothing changed does no work, and still leaves a correct
/// output — including its executable bit.
///
/// The Mach-O backend used to return before the cache was even initialised, so
/// every relink was a full link: 6.84 ms against the ELF path's 2.38 ms on the
/// same inputs. Relinking after a one-file edit is the action a build performs
/// most, so that was the largest real-world cost on this backend.
///
/// The mode check is not incidental. The null verdict rests on the output's
/// size, mtime, inode and device, and `chmod` moves none of those — it changes
/// ctime. An output whose executable bit had been cleared would otherwise stay
/// that way, and a 0644 Mach-O image cannot be run at all.
#[test]
#[cfg(unix)]
fn unchanged_relink_is_a_no_op_but_still_correct() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    use std::os::unix::fs::PermissionsExt;
    let t = Md::new();
    let src = "int helper(int x){ return x * 2; }\nint main(void){ return helper(11); }";
    let o = t.cc("nl.c", src);
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let (exe, out) = t.link(&[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(22));
    let first = std::fs::read(&exe).unwrap();

    // Relink, nothing changed: same bytes back.
    let (exe2, out2) = t.link(&[&o], &libs);
    assert!(
        out2.status.success(),
        "relink: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        std::fs::read(&exe2).unwrap(),
        first,
        "unchanged relink changed the output"
    );

    // Clear the executable bit and relink: the null path must not leave it.
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (exe3, out3) = t.link(&[&o], &libs);
    assert!(
        out3.status.success(),
        "relink: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let mode = std::fs::metadata(&exe3).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o111,
        0o111,
        "relink left it non-executable (mode {mode:o})"
    );
    assert_eq!(Command::new(&exe3).status().unwrap().code(), Some(22));

    // A real edit must produce a real relink.
    let o2 = t.cc("nl.c", &src.replace("x * 2", "x * 3"));
    let (exe4, out4) = t.link(&[&o2], &libs);
    assert!(
        out4.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    assert_eq!(
        Command::new(&exe4).status().unwrap().code(),
        Some(33),
        "an edited input must not take the null path"
    );
}

/// Every N_SECT symbol must name the section it actually lives in.
///
/// The section number is a 1-based index into the sections as the segments
/// EMIT them, which is not the order the linker happens to hold them in:
/// synthetic sections (__stubs, __got, __thread_ptrs) are created after the
/// input-derived ones but emitted first within their segment. Numbering from
/// the internal order gave every symbol n_sect = 1 — nominally __TEXT,__stubs
/// — so `nm` typed even plain functions `S` instead of `T` and a debugger
/// could not resolve a single name. Nothing in the suite noticed, because a
/// wrong section number changes no byte that dyld reads.
#[test]
fn symbol_section_numbers_name_the_containing_section() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // The synthetic sections have to be present or this proves nothing: they
    // are the ones whose creation order differs from their emission order.
    // Importing from a dylib produces __stubs and __got, which are created
    // after the input sections but emitted before them.
    let lib = t.cc("lib.c", "int libfunc(int x){return x+10;} int libdata=77;");
    let (dylib, out) = t.link_to(
        "libfoo.dylib",
        &[&lib],
        &["-dylib", "-install_name", "/usr/lib/libfoo.dylib"],
    );
    assert!(
        out.status.success(),
        "bald -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let o = t.cc(
        "s.c",
        // Several external definitions so the check spans more than one
        // output section: functions land in __text, initialised data in
        // __data, and the zero-initialised array in __bss.
        "extern int libfunc(int); extern int libdata;\n\
         int g = 7; int g2 = 9; int zeroed[64];\n\
         int helper(int x){ return x + g2; }\n\
         int main(void){ zeroed[0] = libfunc(1); return helper(g) + zeroed[0] + libdata; }",
    );
    let (exe, out) = t.link(&[&o, &dylib], &[]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let d = std::fs::read(&exe).unwrap();

    // Walk the load commands: collect (addr, size) per section in emission
    // order, and the symtab location.
    let ncmds = le32(&d, 16) as usize;
    let mut sects: Vec<(String, u64, u64)> = Vec::new();
    let (mut symoff, mut nsyms, mut stroff) = (0usize, 0usize, 0usize);
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = le32(&d, off);
        let sz = le32(&d, off + 4) as usize;
        if cmd == 0x19 {
            let nsects = le32(&d, off + 64) as usize;
            let mut p = off + 72;
            for _ in 0..nsects {
                let name = String::from_utf8_lossy(&d[p..p + 16])
                    .trim_end_matches('\0')
                    .to_string();
                let addr = u64::from_le_bytes(d[p + 32..p + 40].try_into().unwrap());
                let size = u64::from_le_bytes(d[p + 40..p + 48].try_into().unwrap());
                sects.push((name, addr, size));
                p += 80;
            }
        } else if cmd == 0x2 {
            symoff = le32(&d, off + 8) as usize;
            nsyms = le32(&d, off + 12) as usize;
            stroff = le32(&d, off + 16) as usize;
        }
        off += sz;
    }
    assert!(nsyms > 0, "no symbols");
    assert!(
        sects.len() > 3,
        "expected several sections, got {}",
        sects.len()
    );

    let mut checked = 0;
    for i in 0..nsyms {
        let e = symoff + i * 16;
        let n_type = d[e + 4];
        let n_sect = d[e + 5] as usize;
        let n_value = u64::from_le_bytes(d[e + 8..e + 16].try_into().unwrap());
        // N_SECT (0x0e) symbols only; undefined/absolute ones carry no section.
        if n_type & 0x0e != 0x0e {
            continue;
        }
        let strx = le32(&d, e) as usize;
        let name = {
            let s = &d[stroff + strx..];
            String::from_utf8_lossy(&s[..s.iter().position(|&c| c == 0).unwrap()]).to_string()
        };
        // __mh_execute_header / __mh_dylib_header are the documented
        // exception: the symbol names __text but its address is the MACH
        // HEADER, which sits at the image base below every section. ld64 emits
        // it exactly this way ("(__TEXT,__text) ... 0x100000000"), so the
        // containment rule cannot apply to it.
        if name.starts_with("__mh_") && name.ends_with("_header") {
            continue;
        }
        assert!(
            n_sect >= 1 && n_sect <= sects.len(),
            "{name}: n_sect {n_sect} out of range (have {} sections)",
            sects.len()
        );
        let (sname, addr, size) = &sects[n_sect - 1];
        assert!(
            n_value >= *addr && n_value < addr + size,
            "{name}: n_sect {n_sect} says {sname} ({addr:#x}..{:#x}) but the symbol is at {n_value:#x}",
            addr + size
        );
        checked += 1;
    }
    assert!(
        checked >= 3,
        "only {checked} section symbols checked; test is not exercising anything"
    );
}

/// Executables carry an export trie, and hidden definitions stay out of it.
///
/// A private extern is local to the image: ld64 writes it as a local
/// symbol ("was a private external") and leaves it out of the exports. bald
/// once kept every such symbol external and wrote no trie for executables,
/// so dyld fell back to the symbol table and `dlsym` reached 57,000 hidden
/// clang internals. Copies of a weak name merge their visibility: the name
/// is hidden only if every copy is, so one visible copy exports it.
#[test]
fn hidden_definitions_stay_out_of_the_exports() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let a = t.cc(
        "a.c",
        "__attribute__((visibility(\"hidden\"))) int hidden_fn(int x){ return x + 1; }\n\
         __attribute__((weak, visibility(\"hidden\"))) int mixed_weak(void){ return 1; }\n\
         __attribute__((weak, visibility(\"hidden\"))) int hidden_weak(void){ return 2; }\n\
         int visible_fn(int x){ return hidden_fn(x) + mixed_weak() + hidden_weak(); }",
    );
    let b = t.cc(
        "b.c",
        "__attribute__((weak)) int mixed_weak(void){ return 1; }\n\
         __attribute__((weak, visibility(\"hidden\"))) int hidden_weak(void){ return 2; }\n\
         int visible_fn(int); int libfunc(int);\n\
         int main(void){ return visible_fn(1) + hidden_weak() + mixed_weak() + libfunc(0); }",
    );
    // A dynamic executable: a static one has no exports trie to check.
    let lib = t.cc("lib.c", "int libfunc(int x){ return x; }");
    let (dylib, out) = t.link_to(
        "libfoo.dylib",
        &[&lib],
        &["-dylib", "-install_name", "/usr/lib/libfoo.dylib"],
    );
    assert!(
        out.status.success(),
        "bald -dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (exe, out) = t.link(&[&a, &b, &dylib], &[]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exports = exports_text(&exe);
    let exported = |name: &str| {
        exports
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(name))
    };
    for name in ["_main", "_visible_fn", "_mixed_weak", "__mh_execute_header"] {
        assert!(exported(name), "{name} must be exported:\n{exports}");
    }
    for name in ["_hidden_fn", "_hidden_weak"] {
        assert!(!exported(name), "{name} must stay hidden:\n{exports}");
    }
    let symbols = nm(&exe);
    for name in ["_hidden_fn", "_hidden_weak"] {
        assert!(
            symbols
                .lines()
                .any(|line| line.ends_with(&format!(" t {name}"))),
            "{name} must be a local symbol:\n{symbols}"
        );
    }
}

/// An executable replacing a weak definition from a dylib says so.
///
/// libc++ exports `operator new` as a weak definition and calls it through
/// weak-coalesced binds, which dyld points at the first image advertising
/// MH_WEAK_DEFINES that exports the name. Without the flag the executable's
/// replacement served only its own calls: every allocation inside libc++
/// went to libc++'s own `new`, and a replacement allocator's `delete` would
/// free memory it never handed out.
#[test]
fn operator_new_replacement_serves_the_library_too() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "new.cpp",
        "#include <cstdlib>\n#include <new>\n#include <sstream>\n\
         static int count;\n\
         void* operator new(std::size_t n){ ++count; return std::malloc(n); }\n\
         void operator delete(void* p) noexcept { std::free(p); }\n\
         int main(){ std::ostringstream s;\n\
           for (int i = 0; i < 100; ++i) s << \"long enough to allocate \" << i;\n\
           return count > 0 ? 7 : 1; }",
    );
    let (exe, out) = t.link(
        &[&o],
        &["-lc++", "-lSystem", "-L", &format!("{sdk}/usr/lib")],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        file_headers(&exe).contains("WEAK_DEFINES") || {
            let h = Command::new("otool").arg("-hv").arg(&exe).output().unwrap();
            String::from_utf8_lossy(&h.stdout).contains("WEAK_DEFINES")
        },
        "the header must advertise MH_WEAK_DEFINES"
    );
    assert_eq!(
        Command::new(&exe).status().unwrap().code(),
        Some(7),
        "libc++'s allocations must reach the replacement operator new"
    );
}
