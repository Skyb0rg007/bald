//! Mach-O backend tests: archives.

use bald_test_support_macho::image::macho_sections;
use bald_test_support_macho::macho::{
    Md, Sdk, can_execute_macho, exit_code, have_clangxx, make_archive, native_sdk, nm, run,
};
use std::path::{Path, PathBuf};

#[test]
fn archive_relocations_are_validated_when_the_member_is_selected() {
    if !can_execute_macho() {
        eprintln!("skipping: needs native Mach-O execution");
        return;
    }
    let Some(sdk) = Sdk::probe() else {
        return;
    };
    let t = Md::new();
    let member = t.cc(
        "member.c",
        "extern int missing(void); int member(void) { return missing(); }",
    );
    // Corrupt the first relocation of the first section that has any.
    let mut bytes = std::fs::read(&member).unwrap();
    let reloc = macho_sections(&bytes)
        .1
        .iter()
        .find(|s| s.nreloc != 0)
        .map(|s| s.reloff as usize)
        .expect("fixture must contain a relocation");
    bytes[reloc..reloc + 4].copy_from_slice(&i32::MAX.to_le_bytes());
    std::fs::write(&member, bytes).unwrap();
    // A large archive takes the summary path; its unrelated definitions stay
    // unselected even when many members provide the same name.
    let padding = t.cc("padding.c", "int unrelated(void) { return 0; }");
    let padding: Vec<PathBuf> = (0..127)
        .map(|i| {
            let path = t.path(&format!("unused_{i}.o"));
            std::fs::copy(&padding, &path).unwrap();
            path
        })
        .collect();
    let members: Vec<&Path> = std::iter::once(member.as_path())
        .chain(padding.iter().map(PathBuf::as_path))
        .collect();
    let archive = t.archive("libmember.a", &members);
    let main = t.cc("main.c", "int main(void) { return 42; }");
    let exe = t.link_ok(&[&main, &archive], &sdk.libs());
    assert_eq!(exit_code(&exe), Some(42));

    let main = t.cc(
        "needed.c",
        "extern int member(void); int main(void) { return member(); }",
    );
    let (_, linked) = t.link(&[&main, &archive], &sdk.libs());
    assert!(!linked.status.success());
    assert!(String::from_utf8_lossy(&linked.stderr).contains("relocation field"));
}

/// Only the members a link needs are pulled from a static archive; members
/// that reference each other resolve in any order (a fixpoint, not one
/// pass); and a name too long for the ar header round-trips (BSD `#1/<len>`).
#[test]
fn static_archive_members_are_pulled_lazily() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    let t = Md::new();
    let archive = make_archive(
        &t,
        "libstuff.a",
        &[
            // Longer than 16 chars, and mutually recursive with b.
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
    let exe = t.link_ok(&[&m, &archive], &sdk.libs());

    // a_side(6) folds through the mutual recursion to 10.
    assert_eq!(
        exit_code(&exe),
        Some(10),
        "archive members linked but computed wrongly"
    );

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
    let Some(sdk) = native_sdk() else {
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
    let exe = t.link_ok(&[&m], &sdk.with(&["-lhelper", "-L", &dir]));
    assert_eq!(exit_code(&exe), Some(42));
}

/// C++ vague linkage: two TUs sharing a type end up with ONE typeinfo, or
/// `catch` stops matching across the boundary. Routed through an archive
/// member with an inherited catch and a thread-local, the combination that
/// exposed it.
#[test]
fn weak_typeinfo_coalesces_across_translation_units() {
    let Some(sdk) = native_sdk() else {
        return;
    };
    if !have_clangxx() {
        eprintln!("skipping: clang++ unavailable");
        return;
    }
    let t = Md::new();
    let cpp = |name: &str, src: &str| t.cxx_with(name, src, &["-O1"]);
    // `Err` and `Base` are defined in BOTH the library and main: each TU emits
    // its own weak typeinfo for them.
    let lib1 = cpp(
        "lib1.cpp",
        r"
struct Err { int code; };
__thread int tls_counter = 3;
int bump(){ tls_counter += 4; return tls_counter; }
void thrower(int n){ if (n > 2) throw Err{n * 2}; }
",
    );
    let lib2 = cpp(
        "lib2.cpp",
        r"
struct Base { virtual ~Base(){} int v = 6; };
struct Sub : Base { };
void deep_throw(){ throw Sub{}; }
",
    );
    let unused = cpp("unused.cpp", "int unused_member(){ return 999; }");
    let archive = t.archive("libmix.a", &[&lib1, &lib2, &unused]);

    let main_o = cpp(
        "mixmain.cpp",
        r"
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
",
    );
    let exe = t.link_ok(
        &[&main_o, &archive],
        &["-lSystem", "-lc++", "-lc++abi", "-L", sdk.lib_dir()],
    );
    let result = run(&exe);
    assert_eq!(
        result.status.code(),
        Some(24),
        "cross-TU typeinfo did not coalesce: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        !nm(&exe).contains("unused_member"),
        "unreferenced archive member was pulled"
    );
}
