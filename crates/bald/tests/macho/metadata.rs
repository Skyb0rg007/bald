//! Mach-O backend tests: metadata.

use bald_test_support_macho::image::{macho_sections, symbol_table};
use bald_test_support_macho::macho::{
    Md, exit_code, exports_text, file_headers, have_tools, native_sdk, nm,
};
use std::{path::Path, process::Command};

/// `-fixup_chains` produces a runnable executable whose fixups Apple's own
/// tooling can read.
#[test]
fn chained_fixups_executable_runs_and_is_readable() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "cf.c",
        "extern int snprintf(char*, unsigned long, const char*, ...);\n\
         int main(void){ char b[8]; snprintf(b, sizeof b, \"%d\", 20); return b[0]=='2' ? 9 : 1; }",
    );
    let exe = t.link_ok(&[&o], &sdk.with(&["-fixup_chains"]));
    assert_eq!(
        exit_code(&exe),
        Some(9),
        "a chained-fixups executable must run"
    );

    // A wrong ncmds hides every later command, LC_CODE_SIGNATURE included.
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

/// Every image carries an LC_UUID that is a deterministic digest of itself:
/// same inputs, same UUID; different output, different UUID.
#[test]
fn images_carry_a_deterministic_uuid() {
    let Some(sdk) = native_sdk() else {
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
    let a = t.cc("ua.c", "int main(void){ return 3; }");
    let b = t.cc("ub.c", "int main(void){ return 4; }");

    // Same file name in different directories: the ad-hoc signature's
    // identifier comes from the name.
    std::fs::create_dir_all(t.path("u1")).unwrap();
    std::fs::create_dir_all(t.path("u2")).unwrap();
    let p1 = t.link_to_ok("u1/out", &[&a], &sdk.libs());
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

    let p2 = t.link_to_ok("u2/out", &[&a], &sdk.libs());
    assert_eq!(u1, uuid_of(&p2), "same inputs must give the same UUID");

    let p3 = t.link_to_ok("u2/out", &[&b], &sdk.libs());
    assert_ne!(
        u1,
        uuid_of(&p3),
        "different content must give a different UUID"
    );

    // The image still loads and its signature covers the patched UUID.
    assert_eq!(exit_code(&p1), Some(3));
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

/// LC_FUNCTION_STARTS lists every function, statics included, for
/// symbolicating a stripped image.
#[test]
fn function_starts_cover_statics_too() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc(
        "fs.c",
        r"
__attribute__((noinline)) static int hidden_one(int x){ return x + 1; }
__attribute__((noinline)) static int hidden_two(int x){ return x + 2; }
__attribute__((noinline)) int exported_one(int x){ return hidden_one(x) + hidden_two(x); }
int main(void){ return exported_one(3); }
",
    );
    let exe = t.link_ok(&[&o], &sdk.libs());
    assert_eq!(exit_code(&exe), Some(9));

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
    assert!(
        n >= 4,
        "expected at least 4 function starts, got {n}:\n{text}"
    );
    assert!(text.contains("_main"), "main missing:\n{text}");

    // Encoded as deltas, so the addresses must strictly increase.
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

/// An unchanged relink takes the null path and still leaves a correct,
/// executable output; `chmod` moves only ctime, so the mode is checked.
#[test]
#[cfg(unix)]
fn unchanged_relink_is_a_no_op_but_still_correct() {
    use std::os::unix::fs::PermissionsExt;
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let src = "int helper(int x){ return x * 2; }\nint main(void){ return helper(11); }";
    let o = t.cc("nl.c", src);

    let exe = t.link_ok(&[&o], &sdk.libs());
    assert_eq!(exit_code(&exe), Some(22));
    let first = std::fs::read(&exe).unwrap();

    let exe2 = t.link_ok(&[&o], &sdk.libs());
    assert_eq!(
        std::fs::read(&exe2).unwrap(),
        first,
        "unchanged relink changed the output"
    );

    // Clear the executable bit and relink: the null path must not leave it.
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o644)).unwrap();
    let exe3 = t.link_ok(&[&o], &sdk.libs());
    let mode = std::fs::metadata(&exe3).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o111,
        0o111,
        "relink left it non-executable (mode {mode:o})"
    );
    assert_eq!(exit_code(&exe3), Some(22));

    // A real edit must produce a real relink.
    let o2 = t.cc("nl.c", &src.replace("x * 2", "x * 3"));
    let exe4 = t.link_ok(&[&o2], &sdk.libs());
    assert_eq!(
        exit_code(&exe4),
        Some(33),
        "an edited input must not take the null path"
    );
}

/// Every N_SECT symbol names the section it lives in, numbered in emission
/// order — synthetic sections like __stubs and __got are created after the
/// input sections but emitted before them.
#[test]
fn symbol_section_numbers_name_the_containing_section() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // Importing from a dylib produces __stubs and __got.
    let lib = t.cc("lib.c", "int libfunc(int x){return x+10;} int libdata=77;");
    let dylib = t.dylib_ok("libfoo.dylib", &[&lib]);
    // Definitions in __text, __data and __bss.
    let o = t.cc(
        "s.c",
        "extern int libfunc(int); extern int libdata;\n\
         int g = 7; int g2 = 9; int zeroed[64];\n\
         int helper(int x){ return x + g2; }\n\
         int main(void){ zeroed[0] = libfunc(1); return helper(g) + zeroed[0] + libdata; }",
    );
    let exe = t.link_ok(&[&o, &dylib], &[]);
    let d = std::fs::read(&exe).unwrap();

    let sects = macho_sections(&d).1;
    let symbols = symbol_table(&d);
    assert!(!symbols.is_empty(), "no symbols");
    assert!(
        sects.len() > 3,
        "expected several sections, got {}",
        sects.len()
    );

    let mut checked = 0;
    // N_SECT (0x0e) symbols only; undefined/absolute ones carry no section.
    for sym in symbols.iter().filter(|s| s.n_type & 0x0e == 0x0e) {
        let (name, n_sect, n_value) = (&sym.name, sym.n_sect as usize, sym.n_value);
        // The mach-header symbol names __text but sits at the image base, as
        // in ld64.
        if name.starts_with("__mh_") && name.ends_with("_header") {
            continue;
        }
        assert!(
            n_sect >= 1 && n_sect <= sects.len(),
            "{name}: n_sect {n_sect} out of range (have {} sections)",
            sects.len()
        );
        let s = &sects[n_sect - 1];
        let (sname, addr, size) = (&s.name, s.address, s.size);
        assert!(
            n_value >= addr && n_value < addr + size,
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

/// Executables carry an export trie, and hidden definitions stay out of it
/// as local symbols. A weak name is hidden only if every copy is.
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
    let dylib = t.dylib_ok("libfoo.dylib", &[&lib]);
    let exe = t.link_ok(&[&a, &b, &dylib], &[]);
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

/// An executable replacing a weak definition from a dylib (libc++'s
/// `operator new`) sets MH_WEAK_DEFINES, so libc++'s own calls reach it.
#[test]
fn operator_new_replacement_serves_the_library_too() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let o = t.cc_with(
        "new.cpp",
        "#include <cstdlib>\n#include <new>\n#include <sstream>\n\
         static int count;\n\
         void* operator new(std::size_t n){ ++count; return std::malloc(n); }\n\
         void operator delete(void* p) noexcept { std::free(p); }\n\
         int main(){ std::ostringstream s;\n\
           for (int i = 0; i < 100; ++i) s << \"long enough to allocate \" << i;\n\
           return count > 0 ? 7 : 1; }",
        &["-isysroot", &sdk.path],
    );
    let exe = t.link_ok(&[&o], &sdk.with(&["-lc++"]));
    assert!(
        file_headers(&exe).contains("WEAK_DEFINES") || {
            let h = Command::new("otool").arg("-hv").arg(&exe).output().unwrap();
            String::from_utf8_lossy(&h.stdout).contains("WEAK_DEFINES")
        },
        "the header must advertise MH_WEAK_DEFINES"
    );
    assert_eq!(
        exit_code(&exe),
        Some(7),
        "libc++'s allocations must reach the replacement operator new"
    );
}
