#![cfg(not(windows))]

//! ELF `--as-needed` DSO-observer and COMMON-symbol tests.

use bald_test_support_base::elf_core::output_ok;
use bald_test_support_dynamic::pie_as_needed::{AsNeeded, dynamic_row};
use std::{ffi::OsStr, path::PathBuf, process::Command};

fn build_assembly_dso(fixture: &AsNeeded, name: &str, source: &str) -> PathBuf {
    let assembly = fixture.t.path(&format!("{name}.s"));
    let output = fixture.t.path(&format!("lib{name}.so"));
    std::fs::write(&assembly, source).unwrap();
    output_ok(
        Command::new("gcc")
            .args(["-shared", "-nostdlib"])
            .arg(format!("-Wl,-soname,lib{name}.so"))
            .arg("-o")
            .arg(&output)
            .arg(&assembly),
        &format!("building lib{name}.so"),
    );
    output
}

#[test]
fn retained_dso_references_publish_naked_dynamic_imports() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, _, _) = fixture.base_dsos();
    let naked = fixture.naked_reference();
    let weak_observer = fixture.build_dso(
        "weak-observer",
        "extern int leaf(void) __attribute__((weak));\n\
         int observe_leaf(void){ return leaf ? leaf() : 0; }\n",
        &[],
    );
    let typed_observer = build_assembly_dso(
        &fixture,
        "typed-observer",
        ".text\n.globl observe_typed\n.type observe_typed,@function\n\
         observe_typed:\n  mov leaf@GOTPCREL(%rip),%rax\n  ret\n\
         .size observe_typed,.-observe_typed\n\
         .weak leaf\n.type leaf,@function\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );
    let strong_observer = build_assembly_dso(
        &fixture,
        "strong-observer",
        ".globl leaf\n.type leaf,@function\n\
         .section .note.GNU-stack,\"\",@progbits\n",
    );

    let observed = fixture.link(
        "naked-observed-by-dso",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--no-as-needed", weak_observer.as_path()),
            ("--as-needed", naked.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&observed);
    assert!(!dynamic.contains("libprovider.so"));
    assert!(dynamic.contains("libweak-observer.so"));
    assert!(dynamic_row(&dynamic, "leaf").is_some());

    let unprovided = fixture.link(
        "naked-unprovided-observed-by-dso",
        "int main(void){ return 0; }\n",
        &[
            ("--no-as-needed", typed_observer.as_path()),
            ("--as-needed", naked.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&unprovided);
    let leaf = dynamic_row(&dynamic, "leaf").expect("DSO reference did not publish naked import");
    assert!(leaf.contains(" GLOBAL "));
    assert!(leaf.contains(" UND "));
    assert!(leaf.contains(" FUNC "));

    let strong = fixture.link(
        "naked-strong-unprovided-observed-by-dso",
        "int main(void){ return 0; }\n",
        &[
            (
                "--no-as-needed,--unresolved-symbols=report-all",
                strong_observer.as_path(),
            ),
            ("--as-needed", naked.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&strong);
    assert!(dynamic.contains("libstrong-observer.so"));
    assert!(dynamic.lines().any(|line| {
        line.ends_with(" leaf")
            && line.contains(" GLOBAL ")
            && line.contains(" UND ")
            && line.contains(" FUNC ")
    }));
}

#[test]
fn indirect_dso_references_follow_dso_unresolved_symbol_policy() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, _, carrier) = fixture.base_dsos();
    let naked = fixture.naked_reference();
    let observer = fixture.build_dso(
        "weak-observer",
        "extern int leaf(void) __attribute__((weak));\n\
         int observe_leaf(void){ return leaf ? leaf() : 0; }\n",
        &[],
    );
    let observer_carrier = fixture.build_dso(
        "observer-carrier",
        "int carry_observer(void){ return 0; }\n",
        &[&observer],
    );
    let output = fixture.link(
        "naked-observed-indirectly",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--as-needed", observer.as_path()),
            ("--no-as-needed", observer_carrier.as_path()),
            ("--as-needed", naked.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&output);
    assert!(!dynamic.contains("libprovider.so"));
    assert!(!dynamic.contains("libweak-observer.so"));
    assert!(dynamic.contains("libobserver-carrier.so"));
    assert!(dynamic_row(&dynamic, "leaf").is_some());

    let main = fixture.t.path("naked-indirect.c");
    std::fs::write(&main, "int main(void){ return 0; }\n").unwrap();
    fixture.assert_dso_unresolved_policy(
        "naked-indirect",
        &main,
        &[
            OsStr::new("-Wl,--as-needed"),
            provider.as_os_str(),
            naked.as_os_str(),
            OsStr::new("-Wl,--no-as-needed"),
            carrier.as_os_str(),
            OsStr::new("-Wl,-rpath,$ORIGIN"),
        ],
    );
}

#[test]
fn common_definitions_retain_only_later_real_providers() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let provider = fixture.build_dso("common-provider", "int common_leaf = 40;\n", &[]);
    let common = fixture.compile("common.c", "int common_leaf;\n", &["-fcommon"]);
    let before = fixture.link(
        "common-before",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", common.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    assert!(fixture.dynamic(&before).contains("libcommon-provider.so"));
    let after = fixture.link(
        "common-after",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--as-needed", common.as_path()),
        ],
    );
    assert!(!fixture.dynamic(&after).contains("libcommon-provider.so"));

    let strong = fixture.compile("strong-common.c", "int common_leaf = 40;\n", &["-fpic"]);
    let displaced = fixture.link(
        "displaced-common",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", common.as_path()),
            ("--as-needed", provider.as_path()),
            ("--as-needed", strong.as_path()),
        ],
    );
    assert!(
        fixture
            .dynamic(&displaced)
            .contains("libcommon-provider.so")
    );
    let resolved = fixture.link(
        "resolved-common",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", common.as_path()),
            ("--as-needed", strong.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    assert!(!fixture.dynamic(&resolved).contains("libcommon-provider.so"));
}

#[test]
fn common_indirect_providers_follow_dso_unresolved_symbol_policy() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let provider = fixture.build_dso("common-provider", "int common_leaf = 40;\n", &[]);
    let common = fixture.compile("common.c", "int common_leaf;\n", &["-fcommon"]);
    let carrier = fixture.build_dso(
        "common-carrier",
        "int common_carry(void){ return 3; }\n",
        &[&provider],
    );
    let main = fixture.t.path("common-indirect-main.c");
    std::fs::write(&main, "int main(void){ return 0; }\n").unwrap();
    fixture.assert_dso_unresolved_policy(
        "common-indirect",
        &main,
        &[
            OsStr::new("-Wl,--as-needed"),
            provider.as_os_str(),
            OsStr::new("-Wl,--no-as-needed"),
            carrier.as_os_str(),
            common.as_os_str(),
        ],
    );
}

#[test]
fn large_loader_closure_keeps_naked_imports_from_transitive_providers() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let mut libraries = Vec::new();
    for index in (0..64).rev() {
        let source = if index == 63 {
            "int leaf = 7; int step_63(void){ return 0; }".to_owned()
        } else {
            format!(
                "extern int step_{}(void); int step_{index}(void){{ return step_{}(); }}",
                index + 1,
                index + 1
            )
        };
        let dependencies: Vec<&std::path::Path> =
            libraries.last().map(PathBuf::as_path).into_iter().collect();
        libraries.push(fixture.build_dso(&format!("indexed-{index}"), &source, &dependencies));
    }
    libraries.reverse();
    let naked = fixture.naked_reference();
    let inputs: Vec<_> = std::iter::once(("--no-as-needed", libraries[0].as_path()))
        .chain(std::iter::once(("--as-needed", naked.as_path())))
        .chain(
            libraries[1..]
                .iter()
                .map(|path| ("--as-needed", path.as_path())),
        )
        .collect();
    let output = fixture.link(
        "indexed-loader",
        "extern int step_0(void); int main(void){ return step_0(); }",
        &inputs,
    );
    let dynamic = fixture.dynamic(&output);
    assert!(dynamic.contains("libindexed-0.so"));
    let leaf = dynamic_row(&dynamic, "leaf").expect("loaded provider's naked import missing");
    assert!(leaf.contains(" UND "));
    assert!(leaf.contains(" OBJECT "));
    fixture.assert_runs(&output);
}
