#![cfg(target_os = "linux")]
//! Mach-O Objective-C and Swift metadata audit regressions (round 34):
//! inputs built with clang/llvm-mc, linked by bald as ld64.lld and compared
//! with the pinned ld64.lld 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::macho_sections;
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

/// A stand-in SDK: libSystem and a libobjc stub.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    let stub = |file: &str, install: &str, symbols: &str| {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '{install}'\n\
                 current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    };
    stub("libSystem.tbd", "/usr/lib/libSystem.B.dylib", "_printf, _puts, dyld_stub_binder");
    stub("libobjc.tbd", "/usr/lib/libobjc.A.dylib", "_objc_msgSend, __objc_empty_cache");
    root
}

/// Link `inputs` for arm64 macOS with bald (`bald`) or ld64.lld 23.
fn link(t: &Md, bald: bool, inputs: &[&Path], args: &[&str], out: &Path) -> Output {
    let root = sdk(t);
    let program = if bald { bald_executable() } else { reference_lld_path(Flavor::Ld64Lld) };
    let mut command = Command::new(program);
    if bald {
        command.env("BALD_CACHE", "0");
    }
    command
        .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "13.0", "-syslibroot"])
        .arg(&root)
        .args(["-lSystem", "-lobjc"])
        .args(args)
        .arg("-o")
        .arg(out)
        .args(inputs)
        .output()
        .unwrap()
}

/// `(segment, section, size)` of every section header in `image`.
fn section_headers(image: &Path) -> Vec<(String, String, u64)> {
    let data = std::fs::read(image).unwrap();
    macho_sections(&data).1.into_iter().map(|s| (s.segment, s.name, s.size)).collect()
}

/// Severity: wrong-output (runtime: Objective-C classes, categories or
/// protocols never registered). Input: hand-written assembly (an object
/// whose producer names `__DATA_CONST` itself, linked with one that uses
/// clang's `__DATA` spelling).
///
/// ld64.lld 23 (like ld64) maps `__DATA,__objc_classlist` (and the other
/// lists, `__const`, `__cfstring`, `__mod_init_func`, ...) to
/// `__DATA_CONST` before it merges input sections, so an input that already
/// says `__DATA_CONST,__objc_classlist` lands in the same output section:
/// one 16-byte `__objc_classlist`. bald groups input sections into output
/// sections by their original names (`bald-macho-prepare` `sections.rs`
/// `section_names`, unrouted path) and only afterwards renames
/// `__DATA,X` to `__DATA_CONST,X` (`bald-macho-layout` `layout_regions`,
/// via `bald_macho_section_renames::const_data`), so the image gets two
/// section headers both named `__DATA_CONST,__objc_classlist`, 8 bytes
/// each. The Objective-C runtime finds its lists with `getsectiondata`,
/// which returns the first matching header only, so the classes in the
/// second copy are never realized. The same happens to
/// `__objc_imageinfo` (a second, empty header after the merged one).
#[test]
fn data_const_and_data_spellings_merge_into_one_output_section() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let main = t.cc("main.s", ".text\n.globl _main\n.p2align 2\n_main: ret\n");
    let list = |name: &str, segment: &str, class: &str| {
        t.cc(
            name,
            &format!(
                ".section {segment},__objc_classlist,regular,no_dead_strip\n.p2align 3\n.quad {class}\n\
                 .data\n.p2align 3\n{class}: .quad 0\n"
            ),
        )
    };
    let a = list("a.s", "__DATA_CONST", "_class_a");
    let b = list("b.s", "__DATA", "_class_b");
    let mut lists = Vec::new();
    for bald in [false, true] {
        let out = t.path(if bald { "bald" } else { "lld" });
        let linked = link(&t, bald, &[&main, &a, &b], &[], &out);
        assert_success(&linked, if bald { "bald" } else { "ld64.lld" });
        let headers: Vec<_> =
            section_headers(&out).into_iter().filter(|(_, section, _)| section == "__objc_classlist").collect();
        lists.push(headers);
    }
    let expected = vec![("__DATA_CONST".to_string(), "__objc_classlist".to_string(), 16)];
    assert_eq!(lists[0], expected, "ld64.lld changed");
    assert_eq!(lists[1], expected, "bald splits one output section into two headers of the same name");
}

/// Severity: wrong-output (dead Objective-C metadata kept; spurious
/// undefined-symbol error). Input: compiler-generated (clang 18) and
/// hand-written assembly.
///
/// ld64.lld 23 treats the Objective-C sections like any other under
/// `-dead_strip`: the lists clang marks `no_dead_strip` (`__objc_classlist`,
/// `__objc_catlist`, `__objc_selrefs`, `__objc_classrefs`, ...) are roots and
/// everything else (`__objc_const`, `__objc_data`, `__objc_methlist`,
/// `__objc_methname`, ...) lives only if something live refers to it.
/// bald's `is_root` (`crates/bald-macho-live/src/roots.rs`) makes every
/// section whose name starts with `__objc_` a root. Two consequences:
/// (1) two clang objects that both use `@protocol(P)` each emit the
/// protocol; the weak `__OBJC_PROTOCOL_$_P` coalesces to one copy, and
/// ld64.lld drops the losing copy's method and protocol lists from
/// `__objc_const` (0x280 bytes against bald's 0x370);
/// (2) an unreferenced `__objc_const` record pointing at an undefined
/// symbol links with ld64.lld but fails with bald ("undefined symbol").
#[test]
fn dead_strip_does_not_root_every_objc_section() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let protocols = "@protocol P - (void)pm; @optional + (int)cp; @property int pp; @end\n\
                     @protocol Q <P> - (void)qm; @end\n";
    let objc = |name: &str, src: &str| {
        t.compile(
            &["clang", "-target", "arm64-apple-macos11", "-fobjc-runtime=macosx"],
            name,
            &format!("typedef struct objc_object *id;\n{protocols}{src}"),
            &["-O1"],
        )
    };
    let p1 = objc(
        "p1.m",
        "__attribute__((objc_root_class)) @interface Root @end\n\
         id g1(void) { return (id)@protocol(Q); }\n\
         @interface Root (C1) <Q> @end\n\
         @implementation Root (C1) - (void)pm {} - (void)qm {} - (int)pp { return 0; } - (void)setPp:(int)x {} @end\n",
    );
    let p2 = objc(
        "p2.m",
        "__attribute__((objc_root_class)) @interface Root { id isa; } @end\n\
         @implementation Root @end\n\
         id g2(void) { return (id)@protocol(P); }\n\
         id g3(void) { return (id)@protocol(Q); }\n\
         int main(void) { return 0; }\n",
    );
    let mut sizes = Vec::new();
    for bald in [false, true] {
        let out = t.path(if bald { "proto_bald" } else { "proto_lld" });
        let args: &[&str] = if bald { &["-dead_strip"] } else { &["-dead_strip", "-no_objc_relative_method_lists"] };
        let linked = link(&t, bald, &[&p1, &p2], args, &out);
        assert_success(&linked, if bald { "bald" } else { "ld64.lld" });
        let size = section_headers(&out)
            .into_iter()
            .find(|(_, section, _)| section == "__objc_const")
            .map_or(0, |(_, _, size)| size);
        sizes.push(size);
    }
    let mut failures = Vec::new();
    if sizes[0] != sizes[1] {
        failures.push(format!(
            "__objc_const after -dead_strip: ld64.lld {:#x} bytes, bald {:#x} (losing protocol copy kept)",
            sizes[0], sizes[1]
        ));
    }
    let main = t.cc(
        "dead.s",
        ".text\n.globl _main\n.p2align 2\n_main: ret\n\
         .section __DATA,__objc_const\n.p2align 3\nl_dead_ro: .quad _missing_impl\n\
         .subsections_via_symbols\n",
    );
    let lld = link(&t, false, &[&main], &["-dead_strip"], &t.path("dead_lld"));
    assert_success(&lld, "ld64.lld");
    let bald = link(&t, true, &[&main], &["-dead_strip"], &t.path("dead_bald"));
    if !bald.status.success() {
        failures.push(format!(
            "unreferenced __objc_const record kept as a root: {}",
            String::from_utf8_lossy(&bald.stderr).trim()
        ));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
