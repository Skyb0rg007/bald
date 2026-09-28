//! Mach-O backend tests: relocatable.

use bald_test_support_macho::image::*;
use bald_test_support_macho::macho::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// A partial link must produce an object a FINAL link can consume, and the
/// program it yields must behave exactly as if the objects had been linked
/// directly. Running it is the only oracle that covers every rewrite at once:
/// section placement, symbol merging and relocation rebasing all have to be
/// right together for the answer to come out.
#[test]
fn r_partial_link_output_relinks_and_runs() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let a = t.cc(
        "ra.c",
        r#"
extern int snprintf(char*, unsigned long, const char*, ...);
extern int bvar;
int avar = 7;
static const char msg[] = "abc";
int afunc(int x){ return x * 3 + avar + bvar; }
int alen(void){ char b[16]; snprintf(b, sizeof b, "%s", msg); return (int)(b[0]-'a'); }
"#,
    );
    let b = t.cc(
        "rb.c",
        r#"
extern int afunc(int);
extern int alen(void);
int bvar = 11;
static int table[4] = {1,2,3,4};
int main(void){ return afunc(2) + table[2] + alen(); }   /* 24 + 3 + 0 = 27 */
"#,
    );
    let libs = ["-lSystem", "-L", &format!("{sdk}/usr/lib")];

    // Direct link, for the answer the partial link has to reproduce.
    let (direct, out) = t.link(&[&a, &b], &libs);
    assert!(
        out.status.success(),
        "bald: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let want = Command::new(&direct).status().unwrap().code();
    assert_eq!(
        want,
        Some(27),
        "the direct link is the baseline and must be right first"
    );

    let (partial, out) = t.link_to("part.o", &[&a, &b], &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let data = std::fs::read(&partial).unwrap();
    let (filetype, secs) = macho_sections(&data);
    assert_eq!(
        filetype, 1,
        "-r must emit MH_OBJECT (filetype 1), not an image"
    );
    assert!(
        secs.iter().any(|s| s.name == "__text") && secs.iter().any(|s| s.name == "__data"),
        "merged object is missing sections: {secs:?}"
    );

    let (exe, out) = t.link(&[&partial], &libs);
    assert!(
        out.status.success(),
        "relink: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&exe).status().unwrap().code(),
        want,
        "a program linked through -r behaved differently from one linked directly"
    );
}

/// The core mechanic, isolated: a SECTION-BASED relocation stores its target's
/// address in the field itself, so concatenating the sections has to move that
/// stored value too. `__compact_unwind` is where clang emits them — one
/// 8-byte UNSIGNED per function, pointing into `__text`.
///
/// Checked by reading the fields directly rather than by running something,
/// because the second object's `__text` is what moves: if the rebase were
/// dropped, every entry from it would still name the FIRST object's function.
#[test]
fn r_rebases_section_based_relocation_fields() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    // -O1 so each function gets a compact-unwind entry, and two objects so the
    // second one's sections land at a non-zero offset.
    let a = t.cc(
        "ua.c",
        "int ua1(int x){ return x+1; }\nint ua2(int x){ return x+2; }\n",
    );
    let b = t.cc("ub.c", "int ub1(int x){ return x+3; }\n");
    let (partial, out) = t.link_to("u.o", &[&a, &b], &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let data = std::fs::read(&partial).unwrap();
    let (_, secs) = macho_sections(&data);
    let cu = secs
        .iter()
        .find(|s| s.name == "__compact_unwind")
        .expect("clang emits __compact_unwind for these functions");
    let text = secs.iter().find(|s| s.name == "__text").expect("no __text");
    // Every entry's function pointer must land inside the merged __text, and
    // they must be DISTINCT: three functions, three addresses.
    let n = (cu.size / 32) as usize;
    assert_eq!(n, 3, "expected one compact-unwind entry per function");
    let mut fns = Vec::new();
    for i in 0..n {
        let o = cu.file_offset as usize + i * 32;
        fns.push(u64::from_le_bytes(data[o..o + 8].try_into().unwrap()));
    }
    for &f in &fns {
        assert!(
            f >= text.address && f < text.address + text.size,
            "compact-unwind function pointer {f:#x} is outside merged __text \
             ({:#x}..{:#x}) — the section-based relocation field was not rebased",
            text.address,
            text.address + text.size
        );
    }
    fns.sort();
    fns.dedup();
    assert_eq!(
        fns.len(),
        3,
        "two compact-unwind entries name the same address: the second object's \
         __text offset was not added to the fields it relocates"
    );
}

/// What a partial link must NOT resolve. A common stays common and an
/// undefined symbol stays undefined, because allocating or binding them is the
/// FINAL link's decision — `-r` that resolved them would produce an object
/// nothing else could combine with.
#[test]
fn r_leaves_commons_and_undefined_symbols_alone() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    let a = t.cc(
        "ca.c",
        "int shared;\nextern int elsewhere(void);\nint ca(void){ return shared + elsewhere(); }\n",
    );
    let b = t.cc("cb.c", "int shared;\nint cb(void){ return shared; }\n");
    // -fcommon: without it clang emits real definitions and these are
    // duplicates, which is a different test (below).
    let a = {
        let s = t.path("ca.c");
        let o = t.path("ca_common.o");
        let st = Command::new("clang")
            .args(["-target", "arm64-apple-macos11", "-fcommon", "-O0", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .status()
            .unwrap();
        assert!(st.success());
        let _ = a;
        o
    };
    let b = {
        let s = t.path("cb.c");
        let o = t.path("cb_common.o");
        let st = Command::new("clang")
            .args(["-target", "arm64-apple-macos11", "-fcommon", "-O0", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .status()
            .unwrap();
        assert!(st.success());
        let _ = b;
        o
    };
    let (partial, out) = t.link_to("c.o", &[&a, &b], &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let syms = String::from_utf8_lossy(
        &llvm_tool("llvm-nm")
            .args(["-a", "-P"])
            .arg(&partial)
            .output()
            .unwrap()
            .stdout,
    )
    .into_owned();
    let class = |name: &str| -> Option<char> {
        syms.lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.chars().next())
    };
    assert_eq!(
        class("_shared"),
        Some('C'),
        "a common must stay common:\n{syms}"
    );
    assert_eq!(
        class("_elsewhere"),
        Some('U'),
        "an undefined must stay undefined:\n{syms}"
    );
}

/// Two strong definitions of the same name are an error, exactly as they are
/// in a final link and exactly as ld64 reports them under -r. Silently keeping
/// one would put a definition in the output that no input asked for.
#[test]
fn r_rejects_duplicate_definitions() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    let a = t.cc("da.c", "int dup(void){ return 1; }\n");
    let b = t.cc("db.c", "int dup(void){ return 2; }\n");
    let (_, out) = t.link_to("d.o", &[&a, &b], &["-r"]);
    assert!(!out.status.success(), "-r accepted two definitions of _dup");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("duplicate symbol") && err.contains("_dup"),
        "unhelpful error for a duplicate under -r: {err}"
    );
}

/// DWARF does not concatenate: its sections are full of offsets into each
/// other that no relocation carries, so appending a second object's debug info
/// yields something llvm-dwarfdump rejects. ld64 drops it under -r for the
/// same reason — on Mach-O debug info stays in the .o files and only a debug
/// map travels — and so must bald, rather than emit invalid DWARF.
#[test]
fn r_drops_dwarf_rather_than_concatenating_it() {
    if !have_tools() {
        eprintln!("skipping: no cross toolchain");
        return;
    }
    let t = Md::new();
    let mk = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let st = Command::new("clang")
            .args(["-target", "arm64-apple-macos11", "-g", "-O1", "-c"])
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .status()
            .unwrap();
        assert!(st.success());
        o
    };
    let a = mk("ga.c", "int ga(int x){ return x + 1; }\n");
    let b = mk("gb.c", "int gb(int x){ return x + 2; }\n");
    // The inputs really do carry DWARF, or this test proves nothing.
    let (_, in_secs) = macho_sections(&std::fs::read(&a).unwrap());
    assert!(
        in_secs.iter().any(|s| s.segment == "__DWARF"),
        "clang -g produced no __DWARF; this test needs debug inputs"
    );

    let (partial, out) = t.link_to("g.o", &[&a, &b], &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, secs) = macho_sections(&std::fs::read(&partial).unwrap());
    let dwarf: Vec<_> = secs.iter().filter(|s| s.segment == "__DWARF").collect();
    assert!(
        dwarf.is_empty(),
        "-r kept __DWARF sections it cannot merge: {dwarf:?}"
    );
    assert!(
        secs.iter().any(|s| s.name == "__text"),
        "everything was dropped, not just DWARF"
    );
}

/// When two objects define the same weak symbol — every C++ template
/// instantiation and inline function — only one definition can win, and the
/// losers' BODIES must not be carried into the output.
///
/// That is what atom-level placement buys. `-r` cuts each input into
/// symbol-delimited atoms first, so a definition that loses the merge is left
/// out simply by never being placed. Whole-section concatenation could not do
/// it: with no symbol on them, the duplicate bodies fused onto the atom before
/// them and even `-dead_strip` could not remove them, which put six
/// translation units instantiating the same templates at 1.80x a direct link.
///
/// Measured WITHOUT -dead_strip on purpose. Marking the losers dead is the
/// weaker property and an earlier version satisfied it; leaving them out is
/// the one that holds however the final link is invoked.
#[test]
fn r_leaves_out_losing_weak_definitions() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    let cxx = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang++")
            .args(["-std=c++17", "-O1", "-c"])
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
    // Each TU instantiates the same templates, so each emits its own weak copy.
    let mut objs = Vec::new();
    for i in 1..=6 {
        objs.push(cxx(
            &format!("wd{i}.cpp"),
            &format!(
                "#include <vector>\n#include <string>\n#include <map>\n\
                 template <class T> struct Box {{\n\
                   std::vector<T> v; std::map<std::string,T> m;\n\
                   void add(T x){{ v.push_back(x); m[std::to_string(v.size())] = x; }}\n\
                   T sum() const {{ T s{{}}; for (auto& e : v) s += e; \
                     for (auto& p : m) s += p.second; return s; }}\n\
                 }};\n\
                 int f{i}(int n){{ Box<int> b; Box<double> d;\n\
                   for(int k=0;k<n;k++){{ b.add(k); d.add(k*1.5); }}\n\
                   return b.sum() + (int)d.sum(); }}\n"
            ),
        ));
    }
    objs.push(cxx(
        "wdmain.cpp",
        "#include <cstdio>\n\
         int f1(int),f2(int),f3(int),f4(int),f5(int),f6(int);\n\
         int main(){ int s=f1(3)+f2(3)+f3(3)+f4(3)+f5(3)+f6(3); printf(\"%d\\n\", s); return 0; }\n",
    ));
    let refs: Vec<&Path> = objs.iter().map(|p| p.as_path()).collect();

    let (partial, out) = t.link_to("wd.o", &refs, &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // clang++ drives the final link (it knows where libc++ is). No
    // -dead_strip: the duplicates must already be absent.
    let via_r = t.path("wd_via_r");
    let direct = t.path("wd_direct");
    let link = |o: &[&Path], exe: &Path| {
        let out = Command::new("clang++")
            .args(o)
            .arg("-o")
            .arg(exe)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang++ link: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::metadata(exe).unwrap().len()
    };
    let n_r = link(&[&partial], &via_r);
    let n_direct = link(&refs, &direct);

    let a = Command::new(&via_r).output().unwrap();
    let b = Command::new(&direct).output().unwrap();
    assert_eq!(
        a.stdout, b.stdout,
        "the program linked through -r printed something else"
    );

    // 1.15x leaves room for the per-atom alignment padding that splitting
    // introduces; the failure this guards against measured 1.80x.
    assert!(
        n_r as f64 <= n_direct as f64 * 1.15,
        "linking through -r produced {n_r} bytes against {n_direct} for a direct link \
         ({:.2}x): the weak definitions that lost the merge are still being placed",
        n_r as f64 / n_direct as f64,
    );

    // And the merged object itself: a duplicate body that is gone cannot make
    // it larger than the sum of what it should contain. Checked separately
    // because the executable above is dominated by libc++.
    let (_, secs) = macho_sections(&std::fs::read(&partial).unwrap());
    let text = secs
        .iter()
        .find(|s| s.name == "__text")
        .expect("no __text")
        .size;
    let one_tu = {
        let (_, s) = macho_sections(&std::fs::read(&objs[0]).unwrap());
        s.iter()
            .find(|s| s.name == "__text")
            .expect("no __text in input")
            .size
    };
    // Six TUs of near-identical template code plus a tiny main: with the
    // duplicates gone the merged __text is close to ONE of them, not six.
    assert!(
        text < one_tu * 3,
        "merged __text is {text} bytes against {one_tu} for a single translation unit \
         — six near-identical copies suggest none of the duplicates were dropped"
    );
}

/// Removing an unwind record for a function that is gone orphans its LSDA —
/// the exception table in `__gcc_except_tab`. Those are dropped too, which is
/// safe for a reason worth stating: an LSDA is reachable only through the
/// unwind record for its function, and it carries no external symbol, so no
/// later link can name it either.
///
/// The risk is dropping one that IS needed, which does not fail the link — it
/// turns a caught exception into std::terminate at runtime. So this throws and
/// catches through the duplicated template instantiations and checks the
/// answer, and separately checks that the count actually fell: keeping too
/// many is invisible to the exit code.
#[test]
fn r_drops_orphaned_exception_tables_but_no_live_ones() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let t = Md::new();
    std::fs::write(
        t.path("eh.h"),
        "#pragma once\n#include <stdexcept>\n#include <string>\n#include <vector>\n\
         template <class T> T risky(T v) {\n\
           std::vector<T> guard;              /* forces cleanup unwinding */\n\
           guard.push_back(v);\n\
           if (v > 100) throw std::runtime_error(\"too big\");\n\
           return guard[0] * 2;\n\
         }\n\
         template <class T> T guarded(T v) {\n\
           try { return risky<T>(v); }\n\
           catch (const std::runtime_error&) { return -1; }\n\
         }\n",
    )
    .unwrap();
    let cxx = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang++")
            .args(["-std=c++17", "-O1", "-c"])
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
    let mut objs = Vec::new();
    for i in 1..=4 {
        objs.push(cxx(
            &format!("eh{i}.cpp"),
            &format!(
                "#include \"eh.h\"\n\
                 int g{i}(int v){{ return guarded<int>(v) + (int)guarded<double>(v); }}\n\
                 int t{i}(int v){{ try {{ return risky<int>(v); }}\n\
                   catch (const std::exception&) {{ return -7; }} }}\n"
            ),
        ));
    }
    objs.push(cxx(
        "ehmain.cpp",
        "#include <cstdio>\n#include \"eh.h\"\n\
         int g1(int),g2(int),g3(int),g4(int),t1(int),t2(int),t3(int),t4(int);\n\
         int main(){\n\
           int a = g1(5)+g2(5)+g3(5)+g4(5);           /* 4*(10+10)  =  80 */\n\
           int b = g1(200)+g2(200)+g3(200)+g4(200);   /* 4*(-1+-1)  =  -8 */\n\
           int c = t1(999)+t2(999)+t3(999)+t4(999);   /* 4*-7       = -28 */\n\
           int d = t1(3);                             /*               6 */\n\
           printf(\"%d %d %d %d\\n\", a,b,c,d);\n\
           return (a==80 && b==-8 && c==-28 && d==6) ? 42 : 1; }\n",
    ));
    let refs: Vec<&Path> = objs.iter().map(|p| p.as_path()).collect();

    let lsdas = |p: &Path| -> usize {
        let o = llvm_tool("llvm-nm").arg("-a").arg(p).output().unwrap();
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| l.contains("GCC_except_table"))
            .count()
    };
    let total_in: usize = refs.iter().map(|p| lsdas(p)).sum();
    assert!(
        total_in >= 8,
        "inputs carry only {total_in} exception tables; test needs more"
    );

    let (partial, out) = t.link_to("eh.o", &refs, &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The orphans are gone. How many SHOULD remain is not a number worth
    // inventing, so ld64's own -r on the same inputs is the oracle.
    let kept = lsdas(&partial);
    let reference = t.path("eh_ref.o");
    let ld = Command::new("ld")
        .arg("-r")
        .args(&refs)
        .arg("-o")
        .arg(&reference)
        .output()
        .unwrap();
    if ld.status.success() {
        let want = lsdas(&reference);
        assert!(
            kept <= want,
            "-r kept {kept} of {total_in} exception tables where ld64 keeps {want}; \
             the ones belonging to definitions it left out should have gone too"
        );
    }
    assert!(
        kept < total_in,
        "-r kept all {total_in} exception tables, so none of the ones belonging to \
         definitions it left out were removed"
    );

    // And the ones that remain are the right ones — which only running can
    // tell us, because a missing LSDA aborts at throw time rather than failing
    // the link.
    let exe = t.path("eh_exe");
    let link = Command::new("clang++")
        .arg(&partial)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "clang++: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    let run = Command::new(&exe).output().unwrap();
    assert_eq!(
        run.status.code(),
        Some(42),
        "exceptions did not unwind correctly through a -r output \
         (stdout {:?}, signal {:?}) — a live exception table was dropped",
        String::from_utf8_lossy(&run.stdout),
        run.status,
    );
}

/// Identical C string literals from different inputs are contributed once.
/// `S_CSTRING_LITERALS` is the compiler saying those bytes are a VALUE rather
/// than an object with an identity, which is why every linker on the platform
/// coalesces them and why `-r` may too.
///
/// The size check is the one that can fail quietly — a fold that did not
/// happen costs bytes and nothing else — so the strings are also read back
/// through the linked program, because a fold that went wrong would point a
/// reference at the wrong copy.
#[test]
fn r_coalesces_identical_c_strings() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    // Each input has the SAME long literal and one of its own, so the merged
    // section has an exactly predictable size.
    let a = t.cc(
        "lita.c",
        "const char *shared_a(void){ return \"a-shared-literal-of-known-length\"; }\n\
         const char *only_a(void){ return \"only-in-a\"; }\n",
    );
    let b = t.cc(
        "litb.c",
        "const char *shared_b(void){ return \"a-shared-literal-of-known-length\"; }\n\
         const char *only_b(void){ return \"only-in-b\"; }\n",
    );
    let main = t.cc(
        "litmain.c",
        "extern int strcmp(const char*, const char*);\n\
         const char *shared_a(void), *shared_b(void), *only_a(void), *only_b(void);\n\
         int main(void){\n\
           if (strcmp(shared_a(), \"a-shared-literal-of-known-length\")) return 1;\n\
           if (strcmp(shared_b(), \"a-shared-literal-of-known-length\")) return 2;\n\
           if (strcmp(only_a(), \"only-in-a\")) return 3;\n\
           if (strcmp(only_b(), \"only-in-b\")) return 4;\n\
           return 42; }\n",
    );

    let (partial, out) = t.link_to("lit.o", &[&a, &b, &main], &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cstring = |p: &Path| -> u64 {
        let (_, secs) = macho_sections(&std::fs::read(p).unwrap());
        secs.iter()
            .filter(|s| s.name == "__cstring")
            .map(|s| s.size)
            .sum()
    };
    let merged = cstring(&partial);
    let total_in = cstring(&a) + cstring(&b) + cstring(&main);
    let shared = "a-shared-literal-of-known-length".len() as u64 + 1;
    assert!(
        total_in >= shared * 2,
        "inputs do not both carry the shared literal"
    );
    assert!(
        merged <= total_in - shared,
        "merged __cstring is {merged} bytes against {total_in} across the inputs: \
         the literal both of them contain was contributed twice"
    );

    // And every reference still reaches the right bytes.
    let (exe, out) = t.link(&[&partial], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "relink: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        Command::new(&exe).status().unwrap().code(),
        Some(42),
        "a string literal read back through a -r output was wrong \
         (1/2 = the shared one, 3/4 = an input's own)"
    );
}

/// Dropping `__DWARF` from a partial link is only half of what ld64 does, and
/// on its own it destroys debuggability rather than relocating it. The other
/// half is a DEBUG MAP: stabs naming each original object (`N_OSO`) and its
/// source (`N_SO`), with an `N_FUN` pair per function giving the address it
/// landed at. dsymutil follows those back to the .o files, which still hold
/// the DWARF.
///
/// Checked through BOTH final linkers, because they failed differently:
/// without the map, ld64 produced a program with no debug info at all; and
/// bald's own link dropped the stabs on the way through, so the map had to be
/// forwarded there too.
#[test]
fn r_emits_a_debug_map_so_the_result_stays_debuggable() {
    if !can_execute_macho() {
        eprintln!("skipping: not a macOS arm64 host");
        return;
    }
    let Some(sdk) = sdk_path() else {
        eprintln!("skipping: no SDK");
        return;
    };
    let t = Md::new();
    let cc_g = |name: &str, src: &str| -> PathBuf {
        let s = t.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args(["-target", "arm64-apple-macos11", "-g", "-O0", "-c"])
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
    let a = cc_g(
        "dm1.c",
        "int dm_helper(int x){ return x*3; }\nint dm1(int x){ return dm_helper(x)+1; }\n",
    );
    let b = cc_g(
        "dm2.c",
        "extern int dm1(int);\nint main(void){ return dm1(5); }\n",
    );
    // The inputs really do carry DWARF, or there is nothing to map.
    let (_, in_secs) = macho_sections(&std::fs::read(&a).unwrap());
    assert!(
        in_secs.iter().any(|s| s.segment == "__DWARF"),
        "clang -g produced no __DWARF"
    );

    let (partial, out) = t.link_to("dm.o", &[&a, &b], &["-r"]);
    assert!(
        out.status.success(),
        "bald -r: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The DWARF is gone (it cannot be concatenated) but the map replaces it.
    let (_, secs) = macho_sections(&std::fs::read(&partial).unwrap());
    assert!(
        secs.iter().all(|s| s.segment != "__DWARF"),
        "-r kept __DWARF sections"
    );

    let entries = |exe: &Path| -> usize {
        let o = Command::new("dsymutil")
            .arg("-dump-debug-map")
            .arg(exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .matches("filename:")
            .count()
    };

    // Through ld64 (via clang), which is what usually consumes a -r output.
    // A malformed map does not merely lose information here: ld64 SEGFAULTED
    // on one that had the N_FUN entries without their N_BNSYM/N_ENSYM
    // brackets, so a successful link is itself part of the assertion.
    let via_ld64 = t.path("dm_ld64");
    let link = Command::new("clang")
        .arg(&partial)
        .arg("-o")
        .arg(&via_ld64)
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "ld64 could not link the -r output: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    assert_eq!(Command::new(&via_ld64).status().unwrap().code(), Some(16));
    assert_eq!(
        entries(&via_ld64),
        2,
        "ld64 found no debug map in the -r output"
    );

    // And through bald itself, which has to FORWARD the stabs rather than
    // regenerate a map naming an object that holds no DWARF.
    let (via_bald, out) = t.link(&[&partial], &["-lSystem", "-L", &format!("{sdk}/usr/lib")]);
    assert!(
        out.status.success(),
        "bald relink: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(Command::new(&via_bald).status().unwrap().code(), Some(16));
    assert_eq!(
        entries(&via_bald),
        2,
        "bald's own final link dropped the debug map the -r output carried"
    );

    // The map is only useful if it resolves: build the .dSYM and look up a
    // function's line info, which can only come from the original object.
    let ds = Command::new("dsymutil").arg(&via_bald).output().unwrap();
    assert!(
        ds.status.success(),
        "dsymutil: {}",
        String::from_utf8_lossy(&ds.stderr)
    );
    // dsymutil APPENDS .dSYM to the whole file name ("out.exe" ->
    // "out.exe.dSYM"); with_extension would have replaced ".exe" and pointed
    // at a directory that does not exist, which reads as "no debug info".
    let name = via_bald.file_name().unwrap().to_string_lossy().into_owned();
    let dwarf = via_bald
        .with_file_name(format!("{name}.dSYM"))
        .join("Contents/Resources/DWARF")
        .join(&name);
    let dump = llvm_tool("llvm-dwarfdump")
        .arg("--debug-info")
        .arg(&dwarf)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&dump.stdout);
    assert!(
        text.contains("dm_helper") && text.contains("dm1.c"),
        "the .dSYM built from the debug map has no line info for the original source"
    );
}
