//! An archive member that switches between defining a weakly referenced
//! symbol and not: warm and fresh links bind the weak reference as
//! lld-link does, under each `/opt` and root choice.

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{P, bald_as_lld_link, pe_section_bytes, run, tools};
use std::process::Command;

/// Weak demand alone leaves the member lazy; once a separate root
/// activates it, its definition wins.
#[test]
fn weak_references_bind_an_archive_definition_only_once_it_is_activated() {
    if !tools() {
        return;
    }
    let t = P::new();
    let cache = t.path("cache");
    for (target, width, prefix) in [("x86_64-windows-gnu", 8, ""), ("i686-windows-gnu", 4, "_")] {
        let main = t.cc_target(
            target,
            "main.c",
            "__attribute__((weak)) int chosen(void);int entry(void){return chosen ? chosen() : 0;}int (*pointer)(void)=chosen;",
        );
        let root = format!("/include:{prefix}activate");
        for value in [0, 42, 0, 43] {
            let definition = if value == 0 {
                "int unrelated(void){return 9;}".to_owned()
            } else {
                format!("int chosen(void){{return {value};}}")
            };
            let member = t.cc_target(target, "member.c", &format!("{definition} int activate(void){{return 0;}}"));
            run(Command::new("llvm-ar").arg("rcs").arg(t.path("member.a")).arg(&member));
            for flags in [&["/opt:ref"][..], &["/opt:noref"], &["/opt:ref", &root], &["/opt:noref", &root]] {
                for (name, cache) in [("reference", None), ("out", Some(&cache)), ("fresh", None)] {
                    let image = t.path(&format!("{name}.exe"));
                    let mut command = if name == "reference" {
                        reference_lld(Flavor::LldLink)
                    } else {
                        let mut command = bald_as_lld_link(t.dir.path());
                        command
                            .args(["--threads=1", "--stats"])
                            .env("BALD_CACHE", cache.map_or("0".as_ref(), |c| c.as_os_str()));
                        command
                    };
                    run(command
                        .args(["/nodefaultlib", "/safeseh:no", "/entry:entry", "/subsystem:console"])
                        .args(flags)
                        .arg(&main)
                        .arg(t.path("member.a"))
                        .arg(format!("/out:{}", image.display())));
                    let pointer = pe_section_bytes(&image, b".data")[..width].iter().any(|&byte| byte != 0);
                    assert_eq!(
                        pointer,
                        value != 0 && flags.contains(&root.as_str()),
                        "{target} {value} {flags:?} {name}"
                    );
                }
            }
        }
    }
}
