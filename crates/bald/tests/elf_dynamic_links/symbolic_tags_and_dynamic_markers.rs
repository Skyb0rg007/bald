//! `_DYNAMIC` in static and dynamic outputs, the tags `-Bsymbolic` writes,
//! and collected start/stop markers in a shared library, compared with GNU
//! ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

#[test]
fn dynamic_is_defined_only_in_dynamic_outputs() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let obj = t.obj("dynamic", ".data\n.hidden _DYNAMIC\n.quad _DYNAMIC\n.section .note.GNU-stack,\"\",@progbits\n");
    for linker in t.pairs().iter().flatten() {
        let output = t.link(linker, &["entry.o", &obj]);
        assert_eq!(output.status.code(), Some(1), "{}", linker.display());
        assert!(String::from_utf8_lossy(&output.stderr).contains("_DYNAMIC"), "{}", linker.display());
        for option in ["-pie", "-shared"] {
            t.link_ok(linker, &["entry.o", &obj, option]);
            assert!(t.symbols().contains_key("_DYNAMIC"), "{} {option}", linker.display());
        }
    }
}

#[test]
fn bsymbolic_tags_follow_each_reference_and_dtags_mode() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    for (pair, gnu) in t.pairs().iter().zip([true, false]) {
        for linker in pair {
            for legacy in [false, true] {
                for now in [false, true] {
                    let dtags = if legacy { "--disable-new-dtags" } else { "--enable-new-dtags" };
                    let bind: &[&str] = if now { &["-z", "now"] } else { &[] };
                    t.link_ok(linker, &[&["-shared", "-Bsymbolic", "entry.o", dtags], bind].concat());
                    let dynamic = t.readelf("-dW");
                    let case = format!("{} {dtags} {bind:?}:\n{dynamic}", linker.display());
                    assert_eq!(dynamic.contains("(SYMBOLIC)"), gnu, "{case}");
                    let flags = dynamic.lines().find(|line| line.contains("(FLAGS)"));
                    assert_eq!(flags.is_some_and(|line| line.contains("SYMBOLIC")), !(gnu && legacy), "{case}");
                    assert_eq!(dynamic.contains("(BIND_NOW)"), gnu && legacy && now, "{case}");
                }
            }
        }
    }
}

#[test]
fn lld_leaves_a_collected_shared_marker_undefined() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    let obj = t.obj(
        "marker",
        ".section cid,\"a\",@progbits\n.byte 1\n.data\n.globl ptr\nptr: .quad __start_cid\n.section .note.GNU-stack,\"\",@progbits\n",
    );
    let undefined = |t: &AsmLinks| {
        t.readelf("--dyn-syms").lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.ends_with(&["GLOBAL", "DEFAULT", "UND", "__start_cid"])
        })
    };
    let collect = ["-shared", "--gc-sections", "-z", "start-stop-gc", &obj];
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &collect);
        assert!(undefined(&t), "{}", linker.display());
        assert_eq!(t.link(&linker, &[&collect[..], &["--no-undefined"]].concat()).status.code(), Some(1));
        t.link_ok(&linker, &[&collect[..], &["--no-undefined", "--unresolved-symbols=ignore-all"]].concat());
        assert!(undefined(&t), "{}", linker.display());
        t.link_ok(&linker, &["-shared", "--gc-sections", "-z", "nostart-stop-gc", &obj]);
        assert_ne!(t.symbols()["__start_cid"], 0, "{}", linker.display());
    }
}
