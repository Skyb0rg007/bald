//! One `--wrap` mapping across calls, `--defsym` and script aliases,
//! archive providers, warm caches and already-prefixed names, against GNU
//! ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::collections::HashMap;
use std::path::Path;

const REAL: &str = "int foo(void){return 3;}\n";
const WRAPPER: &str = "int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}\n";

fn compile(t: &AsmLinks, file: &str, text: &str) -> String {
    t.compile("clang", file, &["-O0", "-fno-pic", "-fno-pie"], text)
}

/// `entry-<target>.s.o`, whose `_start` exits with `<target>()`.
fn entry(t: &AsmLinks, target: &str) -> String {
    compile(
        t,
        &format!("entry-{target}.s"),
        &format!(".text\n.globl _start\n_start: call {target}\nmov %eax,%edi\nmov $60,%eax\nsyscall\n"),
    )
}

/// Link `flags` and `objects` into `image`, warm with `--stats` when
/// `cache`; its exit status and symbol values.
fn link(
    t: &AsmLinks,
    linker: &Path,
    objects: &[&str],
    flags: &[&str],
    cache: bool,
) -> (Option<i32>, HashMap<String, u64>) {
    let stats: &[&str] = if cache { &["--stats"] } else { &[] };
    t.link_to_ok(linker, "image", &[flags, stats, objects].concat(), cache);
    (t.exit_code("image"), Image::read(&t.path("image")).symbols())
}

#[test]
fn wrapped_calls_and_aliases_match_references_across_providers_orders_and_caches() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let entry_call = entry(&t, "callfoo");
    let same = compile(&t, "same.c", "int foo(void){return 3;} int callfoo(void){return foo();}\n");
    let split = compile(&t, "split.c", "int foo(void); int callfoo(void){return foo();}\n");
    let real = compile(&t, "real.c", REAL);
    let wrapper = compile(&t, "wrap.c", WRAPPER);
    t.tool("llvm-ar", &["rcs", "wrappers.a", &wrapper, &real]);
    for (lld, [reference, candidate]) in t.pairs().into_iter().enumerate() {
        let lld = lld == 1;
        for same_file in [false, true] {
            for archived in [false, true] {
                let mut objects = vec![entry_call.as_str(), if same_file { &same } else { &split }];
                match (archived, same_file) {
                    (true, _) => objects.extend(["--start-group", "wrappers.a", "--end-group"]),
                    (false, true) => objects.push(&wrapper),
                    (false, false) => objects.extend([wrapper.as_str(), &real]),
                }
                // A same-file provider and an archived real provider must
                // not turn a real reference into another wrapper demand.
                for reverse in [false, true] {
                    let mut inputs = objects.clone();
                    if reverse {
                        inputs.swap(0, 1);
                    }
                    let flags = ["--wrap=foo", "--gc-sections"];
                    let (expected, _) = link(&t, &reference, &inputs, &flags, false);
                    assert_eq!(expected, Some(if same_file && !lld { 3 } else { 13 }), "{}", reference.display());
                    let (actual, _) = link(&t, &candidate, &inputs, &flags, false);
                    assert_eq!(actual, expected, "lld {lld} same {same_file} archived {archived} reverse {reverse}");
                }
            }
        }
        let alias_entry = entry(&t, "alias");
        let objects = [alias_entry.as_str(), &wrapper, &real];
        for (script, target) in [(false, "foo"), (false, "__real_foo"), (true, "foo"), (true, "__real_foo")] {
            let alias = if script {
                t.write("alias.ld", &format!("alias = {target};\n"));
                "alias.ld".to_owned()
            } else {
                format!("--defsym=alias={target}")
            };
            let flags = ["--wrap=foo", &alias];
            let (expected, _) = link(&t, &reference, &objects, &flags, false);
            let (actual, symbols) = link(&t, &candidate, &objects, &flags, false);
            assert_eq!(actual, expected, "lld {lld} {alias}");
            let aliased = if target == "foo" { "__wrap_foo" } else { "foo" };
            assert_eq!(symbols["alias"], symbols[aliased], "lld {lld} {alias}");
            // Toggle wrapping on the same output/cache; retained answers
            // must match an uncached link under the same option history.
            for wraps in [&[][..], &["--wrap=foo"], &[], &["--wrap=foo"]] {
                let base = [&["--gc-sections", "--defsym=alias=foo"], wraps].concat();
                let (warm, _) = link(&t, &candidate, &objects, &base, true);
                let (repeated, _) = link(&t, &candidate, &objects, &base, true);
                assert_eq!(repeated, warm, "lld {lld} {wraps:?}");
                let (fresh, _) = link(&t, &candidate, &objects, &base, false);
                assert_eq!(warm, fresh, "lld {lld} {wraps:?}");
            }
        }
        // Removing the actual wrapper provider must fail without
        // publishing a stale successful image; restoring it is usable.
        let flags = ["--gc-sections", "--wrap=foo", "--defsym=alias=foo"];
        link(&t, &candidate, &objects, &flags, true);
        let before = std::fs::read(t.path("image")).unwrap();
        let failed = t.link_to(&candidate, "image", &[&flags[..], &[&alias_entry, &real]].concat(), true);
        assert!(!failed.status.success(), "lld {lld}");
        let after = std::fs::read(t.path("image")).ok();
        assert_eq!(after, lld.then_some(before), "lld {lld}");
        let (restored, _) = link(&t, &candidate, &objects, &flags, true);
        let (fresh, _) = link(&t, &candidate, &objects, &flags, false);
        assert_eq!(restored, fresh, "lld {lld}");
    }
}

#[test]
fn missing_wrappers_fail_and_prefixed_names_wrap_once() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let entry = entry(&t, "foo");
    let real = compile(&t, "real.c", REAL);
    let wrapper = compile(&t, "wrap.c", WRAPPER);
    let deep = compile(
        &t,
        "deep.c",
        "int __real___wrap_foo(void); int __wrap___wrap_foo(void){return __real___wrap_foo()+100;}\n",
    );
    for pair in t.pairs() {
        for linker in &pair {
            t.link_fails(linker, &["--wrap=foo", &entry, &real], "__wrap_foo");
        }
        for wraps in [["--wrap=foo", "--wrap=__wrap_foo"], ["--wrap=__wrap_foo", "--wrap=foo"]] {
            let objects = [entry.as_str(), &real, &wrapper, &deep];
            let (expected, _) = link(&t, &pair[0], &objects, &wraps, false);
            let (actual, _) = link(&t, &pair[1], &objects, &wraps, false);
            assert_eq!(actual, expected, "{} {wraps:?}", pair[1].display());
        }
    }
}
