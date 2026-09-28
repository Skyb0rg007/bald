//! Mach-O backend tests: archives.

use bald_test_support_macho::image::*;
use bald_test_support_macho::macho::*;
use std::{path::PathBuf, process::Command};

#[test]
fn archive_relocations_are_validated_when_the_member_is_selected() {
    if !can_execute_macho() {
        eprintln!("skipping: needs native Mach-O execution");
        return;
    }
    let Some(sdk) = sdk_path() else {
        return;
    };
    let t = Md::new();
    let member = t.cc(
        "member.c",
        "extern int missing(void); int member(void) { return missing(); }",
    );
    let mut bytes = std::fs::read(&member).unwrap();
    let mut off = 32;
    let mut patched = false;
    for _ in 0..le32(&bytes, 16) {
        if le32(&bytes, off) == 0x19 {
            for i in 0..le32(&bytes, off + 64) as usize {
                let section = off + 72 + i * 80;
                if le32(&bytes, section + 60) != 0 {
                    let reloc = le32(&bytes, section + 56) as usize;
                    bytes[reloc..reloc + 4].copy_from_slice(&i32::MAX.to_le_bytes());
                    patched = true;
                    break;
                }
            }
        }
        off += le32(&bytes, off + 4) as usize;
    }
    assert!(patched, "fixture must contain a relocation");
    std::fs::write(&member, bytes).unwrap();
    // A large archive takes the summary path; its unrelated definitions stay
    // unselected even when many members provide the same name.
    let padding = t.cc("padding.c", "int unrelated(void) { return 0; }");
    let padding: Vec<_> = (0..127)
        .map(|i| {
            let path = t.path(&format!("unused_{i}.o"));
            std::fs::copy(&padding, &path).unwrap();
            path
        })
        .collect();
    let archive = t.path("libmember.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&member)
        .args(&padding)
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "{}",
        String::from_utf8_lossy(&ar.stderr)
    );
    let main = t.cc("main.c", "int main(void) { return 42; }");
    let libdir = format!("{sdk}/usr/lib");
    let (exe, linked) = t.link(&[&main, &archive], &["-lSystem", "-L", &libdir]);
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    assert_eq!(Command::new(exe).status().unwrap().code(), Some(42));

    let main = t.cc(
        "needed.c",
        "extern int member(void); int main(void) { return member(); }",
    );
    let (_, linked) = t.link(&[&main, &archive], &["-lSystem", "-L", &libdir]);
    assert!(!linked.status.success());
    assert!(String::from_utf8_lossy(&linked.stderr).contains("relocation field"));
}

/// Static archives link, and only the members a link needs are pulled.
///
/// The Mach-O path had no archive support at all — `-l<name>` searched only
/// .dylib and .tbd, and a `.a` handed over directly was rejected as "not a
/// 64-bit Mach-O object" — while the ELF path had lazy extraction all along.
///
/// Three properties in one link, because they interact:
///   * a member is pulled only if it resolves something still undefined;
///   * members that reference EACH OTHER resolve regardless of their order in
///     the archive, because extraction iterates to a fixpoint rather than
///     making one ordered pass (no `--start-group` needed);
///   * a member name too long for the 16-byte ar header round-trips, which on
///     macOS means the BSD `#1/<len>` encoding.
#[test]
fn static_archive_members_are_pulled_lazily() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let archive = make_archive(
        &t,
        "libstuff.a",
        &[
            // Deliberately longer than 16 chars, and mutually recursive with b.
            (
                "a_member_with_a_very_long_name.c",
                "extern int b_side(int);\nint a_side(int x){ return x <= 0 ? 1 : b_side(x - 1) + 1; }",
            ),
            (
                "b.c",
                "extern int a_side(int);\nint b_side(int x){ return x <= 0 ? 2 : a_side(x - 1) + 2; }",
            ),
            ("u1.c", "int never_used_1(void){ return 1; }"),
            ("u2.c", "int never_used_2(void){ return 2; }"),
        ],
    );
    let m = t.cc(
        "m.c",
        "extern int a_side(int);\nint main(void){ return a_side(6); }",
    );
    let (exe, out) = t.link(
        &[&m, &archive],
        &["-lSystem", "-L", &format!("{sdk}/usr/lib")],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // a_side(6) folds through the mutual recursion to 10.
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(10),
        "archive members linked but computed wrongly"
    );

    // Both mutually-recursive members came in; neither unused one did.
    let n = nm(&exe);
    assert!(
        n.contains("_a_side") && n.contains("_b_side"),
        "circular members not pulled:\n{n}"
    );
    assert!(
        !n.contains("never_used_1") && !n.contains("never_used_2"),
        "unreferenced members were pulled:\n{n}"
    );
}

/// `-l<name>` finds `lib<name>.a` in a -L directory, not just dylibs/stubs.
#[test]
fn dash_l_finds_a_static_archive() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    make_archive(
        &t,
        "libhelper.a",
        &[("h.c", "int helper(int x){ return x * 7; }")],
    );
    let m = t.cc(
        "mm.c",
        "extern int helper(int);\nint main(void){ return helper(6); }",
    );
    let dir = t.dir.path().to_str().unwrap().to_string();
    let (exe, out) = t.link(
        &[&m],
        &[
            "-lhelper",
            "-L",
            &dir,
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald -lhelper: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&exe).status().unwrap().code(), Some(42));
}

/// C++ vague linkage: two translation units sharing a type must end up with
/// ONE typeinfo, or `catch` stops working across the boundary.
///
/// Every TU that needs `struct Err` emits its own weak `__ZTI3Err`. Relocations
/// used to resolve to whichever copy the referencing object happened to carry,
/// so the thrower and the catcher compared two different typeinfo objects and
/// the exception escaped uncaught — `libc++abi: terminating due to uncaught
/// exception of type Err`, while ld64 caught it. bald already picked a
/// coalesced winner for the symbol; the references just did not use it.
///
/// Deliberately routed through an archive member and combined with an
/// inherited catch and a thread-local, because that is the combination that
/// exposed it: each feature works alone.
#[test]
fn weak_typeinfo_coalesces_across_translation_units() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let cpp = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang++")
            .args(["-target", "arm64-apple-macos11", "-O1", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang++: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    };
    if Command::new("clang++")
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    // `Err` and `Base` are defined in BOTH the library and main: each TU emits
    // its own weak typeinfo for them.
    let lib1 = cpp(
        "lib1.cpp",
        r#"
struct Err { int code; };
__thread int tls_counter = 3;
int bump(){ tls_counter += 4; return tls_counter; }
void thrower(int n){ if (n > 2) throw Err{n * 2}; }
"#,
    );
    let lib2 = cpp(
        "lib2.cpp",
        r#"
struct Base { virtual ~Base(){} int v = 6; };
struct Sub : Base { };
void deep_throw(){ throw Sub{}; }
"#,
    );
    let unused = cpp("unused.cpp", "int unused_member(){ return 999; }");
    let archive = t.path("libmix.a");
    let ar = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .args([&lib1, &lib2, &unused])
        .output()
        .unwrap();
    assert!(
        ar.status.success(),
        "ar: {}",
        String::from_utf8_lossy(&ar.stderr)
    );

    let main_o = cpp(
        "mixmain.cpp",
        r#"
struct Err { int code; };
struct Base { virtual ~Base(){} int v = 6; };
extern int bump();
extern void thrower(int);
extern void deep_throw();
extern __thread int tls_counter;
int main(){
    int score = 0;
    score += bump();                                              // 7
    try { thrower(5); } catch (const Err& e) { score += e.code; } // +10
    try { deep_throw(); } catch (const Base& b) { score += b.v; } // +6
    score += (tls_counter == 7);                                  // +1
    return score;                                                 // 24
}
"#,
    );
    let (exe, out) = t.link(
        &[&main_o, &archive],
        &[
            "-lSystem",
            "-lc++",
            "-lc++abi",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(24),
        "cross-TU typeinfo did not coalesce: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        !nm(&exe).contains("unused_member"),
        "unreferenced archive member was pulled"
    );
}
