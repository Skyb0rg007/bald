#![cfg(target_os = "linux")]
//! Which archive members a script or `--defsym` expression's right-hand side
//! extracts: an unused `PROVIDE` and a `DEFINED` guard read nothing, a used
//! or chained one reads its RHS, and GNU folds a script or `--defsym` at its
//! command-line position while LLD reads them after every input, for bald
//! against GNU ld 2.44 and LLD, fresh and retained.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::collections::HashMap;
use std::path::Path;

const NOTE: &str = "\n.section .note.GNU-stack,\"\",@progbits\n";

struct Demand {
    t: AsmLinks,
    linkers: [std::path::PathBuf; 4],
}

impl Demand {
    fn new() -> Option<Self> {
        let t = AsmLinks::ready(&["clang", "llvm-ar"], true)?;
        t.obj("entry", &format!(".text\n.globl _start\n_start: ret{NOTE}"));
        let member = t.obj("member", &format!(".data\n.globl bar,baz\nbar: .quad 7\nbaz: .quad 9{NOTE}"));
        t.tool("llvm-ar", &["rcs", "provider.a", &member]);
        t.obj("use", &format!(".data\n.quad foo{NOTE}"));
        let dormant = t.obj("dormant", &format!(".data\n.globl pull\npull: .quad foo{NOTE}"));
        t.tool("llvm-ar", &["rcs", "dormant.a", &dormant]);
        let linkers = t.gnu_lld_and_bald();
        Some(Self { t, linkers })
    }

    /// Link `args`, which succeeds exactly when `ok`, and on success the
    /// defined symbols' values.
    fn link(&self, linker: &Path, args: &[&str], ok: bool) -> HashMap<String, u64> {
        let output = self.t.link_to(linker, "out", args, false);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), ok, "{} {args:?}: {stderr}", linker.display());
        if !ok {
            return HashMap::new();
        }
        let records = Image::read(&self.t.path("out")).symbol_records(false);
        records.into_iter().filter(|(_, symbol)| symbol.shndx != 0).map(|(name, symbol)| (name, symbol.value)).collect()
    }
}

fn is_lld(linker: &Path) -> bool {
    linker.file_name().unwrap().to_string_lossy().ends_with("lld")
}

#[test]
fn provide_and_defined_reads_follow_script_and_defsym_positions() {
    let Some(d) = Demand::new() else { return };
    for linker in &d.linkers {
        let lld = is_lld(linker);
        let why = linker.display();
        d.t.write("script", "PROVIDE(foo = bar); x = DEFINED(baz) ? 1 : 2;");
        let symbols = d.link(linker, &["-T", "script", "entry.o", "provider.a"], true);
        assert!(symbols["x"] == 2 && !symbols.contains_key("bar") && !symbols.contains_key("baz"), "{why} {symbols:?}");
        let symbols = d.link(linker, &["entry.o", "use.o", "-T", "script", "provider.a"], true);
        assert!(symbols["foo"] == symbols["bar"] && symbols.contains_key("baz"), "{why} {symbols:?}");
        d.link(linker, &["-T", "script", "entry.o", "use.o", "provider.a"], lld);
        d.t.write("script", "foo = DEFINED(bar) ? bar : 0;");
        let symbols = d.link(linker, &["-T", "script", "entry.o", "provider.a"], true);
        if lld {
            assert_eq!(symbols["foo"], symbols["bar"], "{why}");
        } else {
            assert!(symbols["foo"] == 0 && !symbols.contains_key("bar"), "{why} {symbols:?}");
        }
        d.t.write("script", "foo = bar;");
        let symbols = d.link(linker, &["-T", "script", "entry.o", "provider.a"], true);
        assert_eq!(symbols["foo"], symbols["bar"], "{why}");
        for args in [&["entry.o", "provider.a", "-T", "script"][..], &["entry.o", "provider.a", "--defsym=foo=bar"]] {
            let symbols = d.link(linker, args, lld);
            if lld {
                assert_eq!(symbols["foo"], symbols["bar"], "{why} {args:?}");
            }
        }
        let symbols = d.link(linker, &["--defsym=foo=bar", "entry.o", "provider.a"], true);
        assert_eq!(symbols["foo"], symbols["bar"], "{why}");
        // GNU's position rule preserves explicit group rescans, including a
        // script or defsym after the final archive's expanded member.
        for expression in [&["-T", "script"][..], &["--defsym=foo=bar"], &["--defsym", "foo=bar"]] {
            let inside = [&["entry.o", "--start-group", "provider.a"][..], expression, &["--end-group"]].concat();
            let symbols = d.link(linker, &inside, true);
            assert_eq!(symbols["foo"], symbols["bar"], "{why} {expression:?}");
            let after = [&["entry.o", "--start-group", "provider.a", "--end-group"][..], expression].concat();
            d.link(linker, &after, lld);
        }
    }
}

/// Referencing a provided name only in a dormant archive member is not
/// enough; extracting that member later activates its RHS transitively.
#[test]
fn dormant_references_and_chained_provides_activate_only_live_reads() {
    let Some(d) = Demand::new() else { return };
    for linker in &d.linkers {
        let why = linker.display();
        d.t.write("script", "PROVIDE(foo = bar);");
        let symbols = d.link(linker, &["-T", "script", "entry.o", "dormant.a", "provider.a"], true);
        assert!(!symbols.contains_key("bar") && !symbols.contains_key("pull"), "{why} {symbols:?}");
        let symbols = d.link(linker, &["-u", "pull", "entry.o", "dormant.a", "-T", "script", "provider.a"], true);
        assert!(symbols["foo"] == symbols["bar"] && symbols.contains_key("pull"), "{why} {symbols:?}");
        d.t.write("script", "PROVIDE(foo = next); PROVIDE(next = bar);");
        let symbols = d.link(linker, &["entry.o", "use.o", "-T", "script", "provider.a"], true);
        assert!(symbols["foo"] == symbols["next"] && symbols["next"] == symbols["bar"], "{why} {symbols:?}");
    }
}

/// A retained archive closure must bind the expression-demand plan even
/// when the expanded object and member list and the command line are
/// unchanged.
#[test]
fn retained_archive_closures_reselect_after_expression_demand_edits() {
    let Some(d) = Demand::new() else { return };
    for bald in &d.linkers[2..] {
        let _ = std::fs::remove_dir_all(d.t.path("cache"));
        let args = ["-T", "script", "entry.o", "provider.a"];
        d.t.write("script", "PROVIDE(foo = bar); x = DEFINED(baz) ? 1 : 2;");
        d.t.link_to_ok(bald, "warm", &[&args[..], &["--stats"]].concat(), true);
        d.t.write("script", "x = bar;");
        let warm = d.t.link_to_ok(bald, "warm", &[&args[..], &["--stats"]].concat(), true);
        assert!(warm == d.t.link_to_ok(bald, "cold", &args, false), "{}", bald.display());
    }
}
