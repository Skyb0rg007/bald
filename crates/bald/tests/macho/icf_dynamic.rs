//! Mach-O backend tests: icf dynamic.

use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// --icf=all folds two identical functions onto one address, and the program
/// that calls both still works.
///
/// Mach-O needs more than the ELF backend to get here: clang puts every
/// function of a TU in one `__text`, so folding whole input sections would
/// fold nothing. The atoms are cut at symbol boundaries first (see
/// bald-macho-icf), which is why this checks the ADDRESSES and not just that
/// the output got smaller — a smaller `__text` could equally mean something
/// was dropped.
#[test]
fn icf_folds_identical_functions_to_one_address() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // Identical bodies, different names, in different translation units.
    let body = "(int x){ int a = x*7+3; for(int i=0;i<4;i++) a = a*31 ^ (a>>3); return a; }";
    let a = t.cc("ia.c", &format!("int alpha{body}"));
    let b = t.cc("ib.c", &format!("int beta{body}"));
    let m = t.cc(
        "im.c",
        "int alpha(int); int beta(int);\n\
         int main(void){ return alpha(5) == beta(5) ? 42 : 1; }",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    let mut addrs = Vec::new();
    for (label, extra) in [("plain", vec![]), ("icf", vec!["--icf=all"])] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("{label}.out"), &[&a, &b, &m], &args);
        assert!(
            out.status.success(),
            "{label}: bald failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let run = Command::new(&exe)
            .output()
            .expect("the linked binary must run");
        assert_eq!(run.status.code(), Some(42), "{label}: wrong result");
        let syms = nm(&exe);
        let at = |want: &str| -> String {
            syms.lines()
                .find(|l| l.trim_end().ends_with(want))
                .unwrap_or_else(|| panic!("{label}: no {want}:\n{syms}"))
                .split_whitespace()
                .next()
                .unwrap()
                .to_string()
        };
        addrs.push((label, at(" _alpha"), at(" _beta")));
    }
    let (_, pa, pb) = &addrs[0];
    let (_, ia, ib) = &addrs[1];
    assert_ne!(pa, pb, "without --icf the two functions must stay separate");
    assert_eq!(ia, ib, "--icf=all did not fold two identical functions");
}

/// Folding must not break unwinding.
///
/// This is the regression that atom splitting introduced and nearly shipped:
/// a `__compact_unwind` record names its function AND its LSDA with
/// SECTION-based relocations, and cutting `__text` into atoms renumbers every
/// section after it. The LSDA pointer then addressed whatever atom inherited
/// the old number — a piece of code — and the first `throw` aborted instead
/// of being caught. Nothing in a structural check notices; only running it
/// does.
#[test]
fn icf_preserves_exception_handling() {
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
    let cpp = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        // -isysroot: an explicit -target finds no SDK headers on its own, and
        // <stdexcept> is the whole point here.
        let out = Command::new("clang++")
            .args([
                "-target",
                "arm64-apple-macos11",
                "-isysroot",
                &sdk,
                "-O1",
                "-c",
            ])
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
    // Foldable pair (identical bodies) alongside throwing code, so the link
    // both folds AND has to keep the unwind tables right.
    let ea = cpp(
        "ea.cpp",
        "#include <stdexcept>\n\
         int alpha(int x){ int a=x*7+3; for(int i=0;i<4;i++) a=a*31^(a>>3); return a; }\n\
         void thrower_a(int x){ if (x>2) throw std::runtime_error(\"boom-a\"); }\n",
    );
    let eb = cpp(
        "eb.cpp",
        "#include <stdexcept>\n\
         int beta(int x){ int a=x*7+3; for(int i=0;i<4;i++) a=a*31^(a>>3); return a; }\n\
         void thrower_b(int x){ if (x>2) throw std::runtime_error(\"boom-b\"); }\n",
    );
    let em = cpp(
        "em.cpp",
        "#include <stdexcept>\n\
         int alpha(int); int beta(int); void thrower_a(int); void thrower_b(int);\n\
         int main(){\n\
           if (alpha(5) != beta(5)) return 1;\n\
           int c = 0;\n\
           try { thrower_a(9); } catch (const std::exception&) { c++; }\n\
           try { thrower_b(9); } catch (const std::exception&) { c++; }\n\
           return c == 2 ? 42 : 2;\n\
         }\n",
    );
    let (exe, out) = t.link_to(
        "icfeh.out",
        &[&ea, &eb, &em],
        &[
            "--icf=all",
            "-lc++",
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    // 134 (SIGABRT) is the signature of the bug: the throw found no handler
    // because its LSDA pointer had been repointed at code.
    assert_eq!(
        run.status.code(),
        Some(42),
        "exceptions broke under --icf (134 = aborted, i.e. nothing caught)"
    );
}

/// `--icf=safe` folds nothing on Mach-O, and says so by leaving the output
/// exactly as an unfolded link.
///
/// Safe mode means "provably address-insignificant". On ELF that proof is
/// clang's SHT_LLVM_ADDRSIG table; Mach-O objects carry no equivalent, and
/// the established rule for an object without the table is to contribute no
/// folds rather than to guess.
#[test]
fn icf_safe_folds_nothing_on_macho() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    let body = "(int x){ int a = x*7+3; for(int i=0;i<4;i++) a = a*31 ^ (a>>3); return a; }";
    let a = t.cc("sa.c", &format!("int alpha{body}"));
    let b = t.cc("sb.c", &format!("int beta{body}"));
    let m = t.cc(
        "sm.c",
        "int alpha(int); int beta(int);\nint _start(void){ return alpha(1)+beta(2); }",
    );
    let objs = [a.as_path(), b.as_path(), m.as_path()];
    // The SAME basename in two directories: the ad-hoc code signature carries
    // an identifier derived from the output file's name, so comparing
    // "plain.out" against "icf.out" differs by one byte no matter what the
    // linker did.
    std::fs::create_dir_all(t.path("p")).unwrap();
    std::fs::create_dir_all(t.path("s")).unwrap();
    let (plain, o1) = t.link_to("p/x.out", &objs, &["-static"]);
    let (safe, o2) = t.link_to("s/x.out", &objs, &["--icf=safe", "-static"]);
    assert!(o1.status.success() && o2.status.success(), "bald failed");
    assert_eq!(
        std::fs::read(&plain).unwrap(),
        std::fs::read(&safe).unwrap(),
        "--icf=safe changed the output; on Mach-O it has nothing to fold by"
    );
}

/// bald's symbol table must not be thinner than ld64's.
///
/// This is the symbol-table differential the Mach-O ICF/differential work kept
/// pointing at. The existing image differential deliberately compares code
/// with `--no-symbolic-operands`, precisely so it does NOT depend on the
/// symbol table — which left the symbol table itself unchecked, and it was
/// missing three whole classes: the synthesized `__mh_execute_header`, local
/// functions (`static int helper`), and local data (`static const int tbl[]`).
/// An image with none of those symbolicates a backtrace to whatever global
/// happened to precede the frame.
///
/// Compared as a SET of defined symbols, not a byte comparison: the two
/// linkers legitimately differ elsewhere (bald emits chained fixups, so it
/// needs no `dyld_stub_binder` import). What must hold is that every symbol
/// ld64 defines, bald defines too.
#[test]
fn macho_symbol_table_is_not_thinner_than_ld64s() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    if Command::new("ld64.lld")
        .arg("--version")
        .output()
        .map(|o| !o.status.success())
        .unwrap_or(true)
    {
        eprintln!("skipping: ld64.lld unavailable — symbol tables NOT compared");
        return;
    }
    let t = Md::new();
    let o = t.cc(
        "syms.c",
        "static const int tbl0[4] = {1,2,3,4};\n\
         static int helper(int x){ return x*3 + tbl0[x & 3]; }\n\
         int exported_fn(int x){ return helper(x) + 7; }\n\
         int main(void){ return exported_fn(2) & 0x7f; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    let (bald_out, out) = t.link_to("syms.bald", &[&o], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let lld_out = t.path("syms.lld");
    let r = Command::new("ld64.lld")
        .args([
            "-arch",
            "arm64",
            "-platform_version",
            "macos",
            "11.0",
            "11.0",
        ])
        .arg("-o")
        .arg(&lld_out)
        .arg(&o)
        .args([
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
            "-syslibroot",
            &sdk,
        ])
        .output()
        .unwrap();
    if !r.status.success() {
        eprintln!("skipping: ld64.lld declined this link — symbol tables NOT compared");
        return;
    }

    // Defined symbols only: a line from `llvm-nm -a` that begins with an
    // address. Undefined ones ("        U name") are where the two linkers
    // legitimately differ.
    let defined = |p: &Path| -> Vec<String> {
        let out = llvm_tool("llvm-nm").arg("-a").arg(p).output().unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let addr = it.next()?;
                if !addr.chars().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                let _kind = it.next()?;
                let name = it.next()?;
                // Assembler temporaries; neither linker is expected to keep
                // them, and nm shows them only with -a.
                (!name.starts_with('l') && !name.starts_with('L')).then(|| name.to_string())
            })
            .collect()
    };
    let ours = defined(&bald_out);
    let theirs = defined(&lld_out);
    assert!(
        !theirs.is_empty(),
        "ld64.lld defined nothing — the comparison is vacuous"
    );
    let missing: Vec<&String> = theirs.iter().filter(|n| !ours.contains(n)).collect();
    assert!(
        missing.is_empty(),
        "bald's symbol table is missing what ld64 defines: {missing:?}\n  bald:   {ours:?}\n  ld64:   {theirs:?}"
    );
    // Named explicitly so the three classes cannot silently regress.
    for want in [
        "__mh_execute_header",
        "_helper",
        "_tbl0",
        "_exported_fn",
        "_main",
    ] {
        assert!(
            ours.iter().any(|n| n == want),
            "missing {want} from bald's symbol table: {ours:?}"
        );
    }
}

/// `___dso_handle` is the linker's to define, and a real C++ link needs it.
///
/// It identifies the image to `__cxa_atexit`, so clang emits a reference from
/// any translation unit with a static destructor. No object defines it. bald
/// defined nothing, so linking anything substantial failed with "undefined
/// symbol ___dso_handle" — the LLVM static libraries reference it from 49
/// objects, and that was the first thing to stop a real project linking.
#[test]
fn dso_handle_is_synthesized_at_the_mach_header() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // Declared as the compiler declares it, and compared against the mach
    // header's own address so the VALUE is checked, not just resolvability.
    // Mach-O prepends an underscore to C names, so the symbol
    // `__mh_execute_header` is spelled `_mh_execute_header` in C and
    // `___dso_handle` is spelled `__dso_handle`. Getting that wrong compares
    // against a symbol nobody defines.
    // `volatile`, because clang folds a comparison of two distinct extern
    // symbols to a constant — it may assume they differ — and the test then
    // measures the compiler rather than the linker. ld64 "fails" that version
    // too. Loading through volatile pointers forces the real addresses.
    let o = t.cc(
        "dso.c",
        "extern char __dso_handle;\n\
         extern char _mh_execute_header;\n\
         int main(void){\n\
           volatile char *a = &__dso_handle;\n\
           volatile char *b = &_mh_execute_header;\n\
           return a == b ? 42 : 1; }\n",
    );
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald could not resolve ___dso_handle: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "___dso_handle does not point at the mach header"
    );
}

/// Thread-locals whose alignments differ leave padding BETWEEN the
/// thread-local sections, and that has to be allowed.
///
/// bald used to require the thread-local sections to be exactly contiguous —
/// span equal to the sum of their sizes — and failed the link otherwise
/// ("thread-local sections are not contiguous"). A real C++ link hit it with
/// four bytes of padding. The layout is legal: ld64.lld leaves a gap here
/// too, and both images run. What actually matters is that nothing which is
/// NOT thread-local sits inside the span, since dyld copies that span into
/// every thread's block; that is what the check tests now.
#[test]
fn thread_locals_with_mixed_alignment_link_and_run() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    // Initialised and zero thread-locals at several alignments: the shape
    // that puts padding between __thread_data and __thread_bss.
    let o = t.cc(
        "tls.c",
        "_Thread_local char tc = 7;\n\
         _Thread_local __attribute__((aligned(16))) long long td16 = 0x1122334455667788LL;\n\
         _Thread_local int tz_a;\n\
         _Thread_local __attribute__((aligned(32))) double tz_b;\n\
         _Thread_local char tail = 3;\n\
         int main(void){\n\
           tz_a = 12345; tz_b = 2.5;\n\
           if (tc != 7) return 1;\n\
           if (td16 != 0x1122334455667788LL) return 2;\n\
           if (tz_a != 12345) return 3;\n\
           if (tz_b != 2.5) return 4;\n\
           if (tail != 3) return 5;\n\
           void *ps[5] = {&tc,&td16,&tz_a,&tz_b,&tail};\n\
           for (int i=0;i<5;i++) for (int j=i+1;j<5;j++) if (ps[i]==ps[j]) return 6;\n\
           return 42; }\n",
    );
    let (exe, out) = t.link(&[&o], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald refused a legal thread-local layout: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    // Each non-42 code names which variable came back wrong, and 6 means two
    // of them share an address — the failure a bad TLS layout would produce.
    assert_eq!(
        run.status.code(),
        Some(42),
        "thread-locals read back wrong under a padded TLS layout"
    );
}

/// `-framework` resolves, and a class the framework RE-EXPORTS resolves too.
///
/// Two gaps in one program, both found by linking a real Objective-C file
/// rather than another generated C one.
///
/// `-framework` and `-F` were simply unimplemented ("unknown flag"), so no
/// program using a framework could link at all — which is most macOS
/// software.
///
/// Then `_OBJC_CLASS_$_NSArray` was undefined even with Foundation on the
/// line: `Foundation.tbd` declares barely any of the classes people use.
/// `NSArray`, `NSData`, `NSDictionary` and the rest live in
/// `CoreFoundation.tbd`, which Foundation lists under `reexported-libraries`
/// and republishes as its own. A stub reader that stops at the first file
/// cannot see them. NSString is declared by Foundation itself, so a test
/// using only NSString passes while the feature is still broken — this uses
/// NSArray deliberately.
#[test]
fn objc_framework_and_reexported_classes_link_and_run() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let src = t.path("g.m");
    std::fs::write(
        &src,
        r#"
#import <Foundation/Foundation.h>
int main(void) {
    @autoreleasepool {
        // NSArray comes from CoreFoundation, re-exported by Foundation.
        NSArray *a = @[@3, @1, @2];
        NSArray *sorted = [a sortedArrayUsingSelector:@selector(compare:)];
        if ([sorted count] != 3) return 1;
        if ([sorted[0] integerValue] != 1) return 2;
        // NSString is Foundation's own, and the class must be registered.
        NSString *s = [NSString stringWithFormat:@"%@", @"ok"];
        if (![s isEqualToString:@"ok"]) return 3;
        if (NSClassFromString(@"NSArray") == nil) return 4;
    }
    return 42;
}
"#,
    )
    .unwrap();
    let obj = t.path("g.o");
    // Compile runtime-facing Objective-C with Xcode's compiler. A newer
    // standalone LLVM can emit objc_msgSendClass stubs that this Xcode's ld
    // cannot consume. That version skew is unrelated to the framework
    // re-export/class-registration contract under test.
    let cc = Command::new("xcrun")
        .arg("clang")
        .args([
            "-target",
            "arm64-apple-macos11",
            "-isysroot",
            &sdk,
            "-fobjc-arc",
            "-O1",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    if !cc.status.success() {
        eprintln!("skipping: cannot compile Objective-C here");
        return;
    }
    let (exe, out) = t.link(
        &[&obj],
        &[
            "-syslibroot",
            &sdk,
            "-framework",
            "Foundation",
            "-lobjc",
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
        ],
    );
    assert!(
        out.status.success(),
        "bald could not link an Objective-C program: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "Objective-C program misbehaved: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// A COMMON symbol referenced through the GOT needs a GOT slot of its own.
///
/// bald skipped commons when collecting local GOT slots, alongside the
/// imports, on the reasoning that anything not defined in a section "is (or
/// will be) an import". A common is neither: the linker allocates it itself,
/// in `__common`, in this image. With no slot made for it, the
/// `ARM64_RELOC_GOT_LOAD_*` pair resolved to the variable's own address, so
/// the program did `ldr x8, [the variable]` — loading the ZERO CONTENTS of an
/// uninitialised global and using it as a pointer. The first store through it
/// segfaults.
///
/// Found by linking openssl, whose `_global_engine_lock` is exactly this and
/// which crashed before its first line of user code. `-fcommon` is needed to
/// produce the tentative definitions, since clang stopped defaulting to it.
#[test]
fn common_symbol_referenced_through_the_got_gets_a_slot() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let cc_common = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args([
                "-target",
                "arm64-apple-macos11",
                "-isysroot",
                &sdk,
                "-fcommon",
                "-O1",
                "-c",
            ])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    };
    // Tentative definitions in one TU, used from another: clang reaches them
    // through GOT_LOAD relocations, which is the path that was broken.
    let a = cc_common("cg_a.c", "int global_lock;\nint other_common;\n");
    let b = cc_common(
        "cg_b.c",
        "extern int global_lock; extern int other_common;\n\
         int main(void){ global_lock = 40; other_common = 2;\n\
           return global_lock + other_common == 42 ? 42 : 1; }\n",
    );
    let (exe, out) = t.link(&[&a, &b], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    // Without the fix this is a segfault, not a wrong number: the store goes
    // through a null pointer.
    assert_eq!(
        run.status.code(),
        Some(42),
        "a common symbol reached through the GOT read its own contents as a pointer"
    );
}

/// One LC_LOAD_DYLIB per library, even when two inputs name the same one.
///
/// Autolink requests (LC_LINKER_OPTION) routinely repeat what the command
/// line already asked for, and the two can resolve to DIFFERENT FILES with
/// the same install name — an explicit `-lSystem` finding the SDK stub and an
/// object's request finding another copy. Deduplicating by path let both
/// through, so the image carried two LC_LOAD_DYLIBs for
/// `/usr/lib/libSystem.B.dylib` and spent an ordinal on the duplicate.
/// dyld identifies a library by its install name, so that is what has to be
/// unique.
#[test]
fn one_load_dylib_per_install_name() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK (xcrun --show-sdk-path)");
        return;
    };
    let t = Md::new();
    let o = t.cc("dup.c", "int main(void){ return 42; }\n");
    // -lSystem twice, and via two search paths that resolve to different
    // files: the load commands must still name it once.
    let (exe, out) = t.link(
        &[&o],
        &[
            "-syslibroot",
            &sdk,
            "-lSystem",
            "-L",
            &format!("{sdk}/usr/lib"),
            "-lSystem",
            "-L",
            "/usr/lib",
        ],
    );
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(run.status.code(), Some(42));

    // Parse LC_LOAD_DYLIB (0xc) install names straight out of the image.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut names: Vec<String> = Vec::new();
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let sz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0xc {
            let s = &d[off + 24..off + sz];
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            names.push(String::from_utf8_lossy(&s[..end]).into_owned());
        }
        off += sz;
    }
    let mut uniq = names.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(
        names.len(),
        uniq.len(),
        "duplicate LC_LOAD_DYLIB entries: {names:?}"
    );
}

/// `__bss` must read as ZERO at process start.
///
/// __bss and __common are zerofill: vm space, no file space, so a segment's
/// vmsize exceeds its filesize. bald then started __LINKEDIT at
/// `data_fileoff + data_filesize` while __LINKEDIT's vmaddr cleared the whole
/// `data_vmsize` — so the file offsets and vm addresses fell out of lockstep
/// by exactly the zerofill size, and the loader handed the program
/// __LINKEDIT's bytes as the initial contents of __bss.
///
/// It took a real C++ program to notice: LLVM's `GlobalParser` is a
/// `ManagedStatic` in __bss, its pointer came up non-null from leaked
/// LINKEDIT bytes, LLVM skipped constructing it and dereferenced the garbage
/// — a crash in a static initializer before main, with every relocation and
/// every fixup correct. Whether it crashed at all depended on which bytes
/// landed there, so the same bug was silently present in links that worked.
///
/// The bss here is deliberately larger than a page so it extends past the
/// file-backed part of the segment, which is where the leak was.
#[test]
fn bss_reads_as_zero_at_startup() {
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
        "bss.c",
        "static char big_bss[300000];\n\
         static void *ptr_bss[512];\n\
         int main(void){\n\
           for (unsigned long i = 0; i < sizeof big_bss; i++)\n\
             if (big_bss[i]) return 1;\n\
           for (unsigned long i = 0; i < 512; i++)\n\
             if (ptr_bss[i]) return 2;\n\
           return 42; }\n",
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];
    // Both fixup encodings: the leak was in the segment layout, so it was
    // present in each, and only the bytes that happened to land there differed.
    for (label, extra) in [("chained", vec![]), ("classic", vec!["-no_fixup_chains"])] {
        let args: Vec<&str> = extra.iter().copied().chain(libs.iter().copied()).collect();
        let (exe, out) = t.link_to(&format!("bss_{label}.out"), &[&o], &args);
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
            "{label}: __bss was not zero at startup (1 = byte array, 2 = pointer array)"
        );
    }
}

/// Every segment's file offset must track its vm address by the same delta.
///
/// This is the invariant behind the __bss leak, checked structurally rather
/// than by consequence. __bss/__common are zerofill, so a segment's vmsize
/// exceeds its filesize; if the NEXT segment's file offset advances by only
/// the filesize while its vmaddr advances by the vmsize, the two drift apart
/// by the zerofill size — and the bytes the zerofill vm range maps to are the
/// next segment's. ld64 keeps the delta constant across every segment.
///
/// The runtime version of this test (`bss_reads_as_zero_at_startup`) does NOT
/// reproduce the original failure: a small program either has its bss
/// optimised away or too little file-backed data to place __LINKEDIT where it
/// overlaps. This one fails on the old layout for any link with zerofill,
/// which is what makes it the regression guard.
#[test]
fn segments_keep_file_and_vm_offsets_in_lockstep() {
    if !have_tools() {
        eprintln!("skipping: arm64 cross toolchain unavailable");
        return;
    }
    let t = Md::new();
    // Initialised data AND a large bss: the shape that creates a zerofill gap
    // between __DATA's file content and the next segment.
    let o = t.cc(
        "lock.c",
        "int init_data[64] = {1,2,3,4};\n\
         char big_bss[300000];\n\
         void *ptr_bss[512];\n\
         int _start(void){ return init_data[0] + big_bss[7] + (ptr_bss[3] != 0); }\n",
    );
    let (exe, out) = t.link(&[&o], &["-static"]);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut segs: Vec<(String, u64, u64, u64, u64)> = Vec::new();
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let sz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == 0x19 {
            let name = String::from_utf8_lossy(&d[off + 8..off + 24])
                .trim_end_matches('\0')
                .to_string();
            let g = |k: usize| u64::from_le_bytes(d[off + k..off + k + 8].try_into().unwrap());
            segs.push((name, g(24), g(32), g(40), g(48))); // vmaddr, vmsize, fileoff, filesize
        }
        off += sz;
    }
    // __PAGEZERO is unmapped and carries no file bytes; it sets no delta.
    let mapped: Vec<_> = segs
        .iter()
        .filter(|s| s.0 != "__PAGEZERO" && s.2 > 0)
        .collect();
    assert!(
        mapped.len() >= 2,
        "expected several mapped segments, got {mapped:?}"
    );
    let delta = mapped[0].1 - mapped[0].3;
    for s in &mapped {
        assert_eq!(
            s.1 - s.3,
            delta,
            "segment {} breaks file/vm lockstep: vmaddr {:#x} fileoff {:#x} \
             (delta {:#x}, expected {:#x}) — the zerofill gap before it maps this \
             segment's file bytes into the previous segment's bss",
            s.0,
            s.1,
            s.3,
            s.1 - s.3,
            delta
        );
    }
}

/// `-rpath` must emit LC_RPATH, and a dylib found through it must load.
///
/// bald PARSED -rpath into args.rpath and then dropped it: no LC_RPATH was
/// ever written, and the constant did not exist in the codebase. Any program
/// whose dependency has an `@rpath/...` install name — which is how virtually
/// every macOS app, framework and Swift package ships its libraries — failed
/// at startup with "Library not loaded: @rpath/...", after linking cleanly.
///
/// The test throws an exception ACROSS the dylib boundary as well, so it
/// covers unwinding through two images rather than only the load.
#[test]
fn rpath_is_emitted_and_dyld_finds_the_dylib() {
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
    let cpp = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang++")
            .args([
                "-target",
                "arm64-apple-macos11",
                "-isysroot",
                &sdk,
                "-O1",
                "-c",
            ])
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
    let lib = cpp(
        "rp_lib.cpp",
        "#include <stdexcept>\n\
         __attribute__((visibility(\"default\"))) void lib_throw(int x){\n\
           if (x > 0) throw std::runtime_error(\"from dylib\"); }\n",
    );
    let mainobj = cpp(
        "rp_main.cpp",
        "#include <stdexcept>\n\
         void lib_throw(int);\n\
         int main(){ int c = 0;\n\
           try { lib_throw(1); } catch (const std::runtime_error &) { c = 1; }\n\
           try { lib_throw(1); } catch (const std::exception &) { c++; }\n\
           return c == 2 ? 42 : 1; }\n",
    );
    let libs = [
        "-lc++",
        "-lSystem",
        "-L",
        &format!("{sdk}/usr/lib"),
        "-syslibroot",
        &sdk,
    ];

    // The install name is @rpath-relative, so only an LC_RPATH can resolve it.
    let dylib_args: Vec<&str> = ["-dylib", "-install_name", "@rpath/librp.dylib"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (dylib, out) = t.link_to("librp.dylib", &[&lib], &dylib_args);
    assert!(
        out.status.success(),
        "dylib: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let exe_args: Vec<&str> = ["-rpath", "@executable_path"]
        .iter()
        .copied()
        .chain(libs.iter().copied())
        .collect();
    let (exe, out) = t.link_to("rp.out", &[&mainobj, &dylib], &exe_args);
    assert!(
        out.status.success(),
        "exe: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The load command must actually be there.
    let d = std::fs::read(&exe).unwrap();
    let ncmds = u32::from_le_bytes(d[16..20].try_into().unwrap()) as usize;
    let mut off = 32usize;
    let mut rpaths = 0;
    for _ in 0..ncmds {
        let cmd = u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
        let sz = u32::from_le_bytes(d[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmd == (0x1c | 0x8000_0000) {
            rpaths += 1;
        }
        off += sz;
    }
    assert_eq!(rpaths, 1, "expected exactly one LC_RPATH, found {rpaths}");

    let run = Command::new(&exe)
        .output()
        .expect("the linked binary must run");
    assert_eq!(
        run.status.code(),
        Some(42),
        "dyld could not load the @rpath dylib, or unwinding across it failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn icf_deep_local_chains_keep_distinct_leaves_and_fold_clones() {
    use std::fmt::Write as _;
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let depth = 64;
    let mut source = String::new();
    for (prefix, leaf) in [('a', 1), ('b', 2), ('c', 1)] {
        for i in (0..depth).rev() {
            let body = if i + 1 == depth {
                leaf.to_string()
            } else {
                format!("{prefix}{}()", i + 1)
            };
            writeln!(
                source,
                "__attribute__((noinline)) int {prefix}{i}(void) {{ return {body}; }}"
            )
            .unwrap();
        }
    }
    let object = t.cc("deep-icf.c", &source);
    for threads in ["--threads=1", "--threads=4"] {
        let (image, output) = t.link(&[&object], &["-dylib", "--icf=all", threads]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = nm(&image);
        let symbols: std::collections::HashMap<_, _> = text
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let address = u64::from_str_radix(fields.next()?, 16).ok()?;
                fields.next()?;
                Some((fields.next()?, address))
            })
            .collect();
        let mut distinct = std::collections::HashSet::new();
        for i in 0..depth {
            let a = symbols[format!("_a{i}").as_str()];
            let b = symbols[format!("_b{i}").as_str()];
            let c = symbols[format!("_c{i}").as_str()];
            assert!(distinct.insert(a), "different A depths folded");
            assert!(distinct.insert(b), "different depths or leaves folded");
            assert_eq!(a, c, "identical chains did not fold at depth {i}");
        }
    }
}
